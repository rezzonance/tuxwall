#!/usr/bin/env python3
import base64
import concurrent.futures
import errno
import gzip
import hashlib
import hmac
import io
import ipaddress
import itertools
import json
import mimetypes
import os
import pwd
import glob
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import OrderedDict, deque
from datetime import datetime, timezone
from uuid import uuid4
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Sibling modules live under the web root: never leave __pycache__ there.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import topology as _topology
except Exception as _exc:  # the API must still start without it
    print("tuxwall: topology module unavailable: %r" % _exc, flush=True)
    _topology = None
import wan as _wan  # noqa: E402  WAN lookups (3.6.0 step 3a); stdlib + topology only
try:
    import wan_failover as _wfo  # WAN failover, dashboard side (3.6.4): reads tuxwall-wanmon's state
except Exception as _exc:
    print("tuxwall: wan_failover module unavailable: %r" % _exc, flush=True)
    _wfo = None
try:
    import fw_guard as _fw_guard
    import fw_snap as _fw_snap
except Exception as _exc:
    print("tuxwall: firewall guard/snapshot modules unavailable: %r" % _exc, flush=True)
    _fw_guard = _fw_snap = None
try:
    import backups as _bk
except Exception as _exc:
    print("tuxwall: backups module unavailable: %r" % _exc, flush=True)
    _bk = None
try:
    import fw_lint as _fw_lint
    import fw_edit as _fw_edit
    import fw_hits as _fw_hits
except Exception as _exc:
    print("tuxwall: firewall findings/edit/hits modules unavailable: %r" % _exc, flush=True)
    _fw_lint = _fw_edit = _fw_hits = None
try:
    import crowdsec_fw as _csfw
except Exception as _exc:
    print("tuxwall: crowdsec_fw module unavailable: %r" % _exc, flush=True)
    _csfw = None
try:
    import kea_conf as _kea_conf
except Exception as _exc:  # strict JSON only (no Kea comments) without it
    print("tuxwall: kea_conf module unavailable: %r" % _exc, flush=True)
    _kea_conf = None
try:
    import devicewatch as _dw
except Exception as _exc:  # device monitoring views answer "unavailable" without it
    print("tuxwall: devicewatch module unavailable: %r" % _exc, flush=True)
    _dw = None
try:
    import suricata_suppress as _ssup
except Exception as _exc:  # rule suppression answers 503 without it
    print("tuxwall: suricata_suppress module unavailable: %r" % _exc, flush=True)
    _ssup = None
try:
    import devicewatch_guidance as _dg
except Exception as _exc:  # findings are shown without "What to do" without it
    print("tuxwall: devicewatch_guidance module unavailable: %r" % _exc, flush=True)
    _dg = None
try:
    import svc_health as _svch
except Exception as _exc:  # only the systemd service checks raise incidents without it
    print("tuxwall: svc_health module unavailable: %r" % _exc, flush=True)
    _svch = None
try:
    import wan_watch as _ww
except Exception as _exc:  # WAN incidents open on the first failed check without it
    print("tuxwall: wan_watch module unavailable: %r" % _exc, flush=True)
    _ww = None
try:
    import core_services as _cs
except Exception as _exc:  # the Overview card falls back to systemd's list without it
    print("tuxwall: core_services module unavailable: %r" % _exc, flush=True)
    _cs = None
try:
    import alert_history as _ah
except Exception as _exc:  # System > Alerts answers 503 and pushes are not logged without it
    print("tuxwall: alert_history module unavailable: %r" % _exc, flush=True)
    _ah = None
try:
    import alert_types as _at
except Exception as _exc:  # every alert keeps "Push + dashboard" (the 3.4.2 behaviour) without it
    print("tuxwall: alert_types module unavailable: %r" % _exc, flush=True)
    _at = None
try:
    import quarantine as _qm
except Exception as _exc:  # quarantine routes answer 503 without it
    print("tuxwall: quarantine module unavailable: %r" % _exc, flush=True)
    _qm = None
try:
    import canary_libs as _clibs
except Exception as _exc:  # no honeypot library check without it
    print("tuxwall: canary_libs module unavailable: %r" % _exc, flush=True)
    _clibs = None
try:
    import ddns as _ddns
except Exception as _exc:  # DNS > Dynamic DNS answers 503 without it
    print("tuxwall: ddns module unavailable: %r" % _exc, flush=True)
    _ddns = None
try:
    import plugin_accounts as _pa
except Exception as _exc:  # no plugin runs without it (never a shared fallback account)
    print("tuxwall: plugin_accounts module unavailable: %r" % _exc, flush=True)
    _pa = None


# Modules split out of this file (3.6.0: deception.py, ...) read what still
# lives here through _host = _Globals(globals()) (bind() at their import).
class _Globals:
    """api_server.py's globals by attribute, read at call time: modules split
    out of this file use it for what still lives here (a test replacing a name
    here is seen there too)."""
    __slots__ = ("_g",)

    def __init__(self, g):
        self._g = g

    def __getattr__(self, name):
        try:
            return self._g[name]
        except KeyError:
            raise AttributeError(name) from None


def _topo(fn, default=""):
    """Call a topology accessor; '' (or default) when unavailable."""
    if _topology is None:
        return default
    try:
        return getattr(_topology, fn)() or default
    except Exception:
        return default

KEA_SOCKET = "/run/kea/kea4-ctrl-socket"
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8008
SOCKET_TIMEOUT = 5.0

# --- Bandwidth (WAN/interface rates, vnstat history, per-client traffic, Top Downloaders): www/includes/bandwidth.py 
import bandwidth as _bwm  # noqa: E402
_bwm.bind(_Globals(globals()))


# --- Monitors (SystemMonitor, LatencyMonitor + latency history, Router Insights history): www/includes/monitors.py 
import monitors as _mon  # noqa: E402
_mon.bind(_Globals(globals()))


BLOCKLIST_DIR = "/var/lib/tuxwall"
BLOCKLIST_CONFIG = os.path.join(BLOCKLIST_DIR, "blocklists.json")
BLOCKLIST_WHITELIST = os.path.join(BLOCKLIST_DIR, "whitelist.json")
CLIENT_BANS_FILE = os.path.join(BLOCKLIST_DIR, "bans.json")
CLIENT_BANS_CONF = "/var/lib/unbound/client-bans.conf"
BLOCKLIST_CONF = "/var/lib/unbound/blocklist.conf"
BLOCKLIST_BACKUP = BLOCKLIST_CONF + ".bak"
BLOCKLIST_MAX_BYTES = 50 * 1024 * 1024
BLOCKLIST_FETCH_TIMEOUT = 90
DEFAULT_BLOCKLIST_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

EVENT_RE = re.compile(
    r"^(?P<ts>\S+)\s+\S+\s+kernel:\s+\[UFW\s+(?P<action>ALLOW|BLOCK)\]"
    r"\s+IN=(?P<in>\S*)"
    r"\s+OUT=(?P<out>\S*)"
    r".*?SRC=(?P<src>\S+)"
    r"\s+DST=(?P<dst>\S+)"
    r".*?PROTO=(?P<proto>\S+)"
    r"(?:\s+SPT=(?P<spt>\S+))?"
    r"(?:\s+DPT=(?P<dpt>\S+))?"
)

STATE_ACTIVE = 0
STATE_DECLINED = 1
STATE_EXPIRED = 2

OUI_CSV = "/usr/share/ieee-data/oui.csv"
_OUI_DB = None

OS_HINTS = (
    ("APPLE", "apple"),
    ("GOOGLE", "android"),
    ("SAMSUNG", "android"),
    ("LG ELECTRONICS", "android"),
    ("HUAWEI", "android"),
    ("XIAOMI", "android"),
    ("MOTOROLA", "android"),
    ("NOKIA", "android"),
    ("SONY MOBILE", "android"),
    ("HTC", "android"),
    ("ONEPLUS", "android"),
    ("OPPO", "android"),
    ("VIVO", "android"),
    ("ZTE", "android"),
    ("ERICSSON", "android"),
    ("REALME", "android"),
    ("LENOVO MOBILE", "android"),
    ("MICROSOFT", "windows"),
    ("XBOX", "windows"),
    ("MICRO-STAR", "windows"),
    ("RASPBERRY", "linux"),
    ("REDHAT", "linux"),
    ("SYSTEM76", "linux"),
    ("LINARO", "linux"),
    ("NVIDIA", "linux"),
)


def _load_oui_db():
    db = {}
    try:
        with open(OUI_CSV, errors="replace") as f:
            for line in f:
                parts = line.split(",", 3)
                if len(parts) < 3 or parts[0] not in ("MA-L", "MA-M"):
                    continue
                db[parts[1].strip().upper()] = parts[2].strip().strip('"')
    except OSError:
        return {}
    return db


def oui_vendor(mac):
    global _OUI_DB
    if _OUI_DB is None:
        _OUI_DB = _load_oui_db()
    if not mac:
        return ""
    prefix = mac.replace(":", "").replace("-", "").upper()[:6]
    if len(prefix) < 6:
        return ""
    return _OUI_DB.get(prefix, "")


def vendor_os(vendor, hostname=""):
    v = (vendor or "").upper()
    h = (hostname or "").lower().split(".")[0]

    if any(t in h for t in ("iphone", "ipad", "ipod", "apple-tv", "appletv")):
        return "apple"
    if any(t in h for t in ("macbook", "imac", "mac-mini", "macmini", "macpro", "mbp", "mba")):
        return "mac"
    if any(t in h for t in ("chromebook", "chronos", "pixelbook")) or h.startswith("cyan"):
        return "chromebook"
    if any(t in h for t in ("android", "galaxy", "pixel", "redmi", "xiaomi", "huawei",
                            "oneplus", "oppo", "vivo", "zte", "nokia", "samsung",
                            "motorola", "moto", "lenovo", "realme")):
        return "android"
    if any(t in h for t in ("ubuntu", "debian", "fedora", "archlinux", "manjaro", "kali",
                            "nixos", "alpine", "centos", "rocky", "pop_os", "pop-os",
                            "linux", "raspbian", "raspberrypi", "raspberry-pi")):
        return "linux"
    if (h.startswith(("desktop-", "laptop-", "win-")) or h in ("pc", "windows")
            or "windows" in h or "laptop" in h or " pc" in h or h.endswith("-pc")):
        return "windows"

    os_name = ""
    for fragment, name in OS_HINTS:
        if fragment in v:
            os_name = name
            break
    return os_name or "other"


def kea_command(command, arguments=None):
    payload = {"command": command, "service": ["dhcp4"]}
    if arguments is not None:
        payload["arguments"] = arguments
    body = json.dumps(payload).encode("utf-8")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(SOCKET_TIMEOUT)
    try:
        sock.connect(KEA_SOCKET)
        sock.sendall(body)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    finally:
        sock.close()
    raw = b"".join(chunks).strip()
    if not raw:
        raise RuntimeError("Empty response from Kea control socket")
    return json.loads(raw)


def service_active(name):
    try:
        out = subprocess.run(
            ["systemctl", "is-active", name],
            capture_output=True, text=True, timeout=5,
        )
        return out.stdout.strip() == "active"
    except Exception:
        return False


_ROUTER_CACHE = {"ts": 0, "data": None}


def router_static():
    """Gateway (the server itself) as a static entry."""
    now = time.time()
    if _ROUTER_CACHE["data"] and now - _ROUTER_CACHE["ts"] < 300:
        return _ROUTER_CACHE["data"]
    ip = ""
    try:
        kea = _read_kea()
        d4 = kea.get("Dhcp4", {})
        for o in d4.get("option-data", []):
            if o.get("name") == "routers":
                ip = o.get("data", "")
        if not ip:
            for s in d4.get("subnet4", []):
                for o in s.get("option-data", []):
                    if o.get("name") == "routers":
                        ip = o.get("data", "")
                if not ip:
                    subnet = s.get("subnet", "")
                    if "/" in subnet:
                        ip = subnet.rsplit("/", 1)[0].rsplit(".", 1)[0] + ".1"
    except (OSError, ValueError):
        pass
    mac = ""
    if ip:
        try:
            proc = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=5)
            for iface in json.loads(proc.stdout):
                for a in iface.get("addr_info", []):
                    if a.get("family") == "inet" and a.get("local") == ip:
                        mac = iface.get("address", "")
                        break
        except Exception:
            pass
    hostname = "gateway"
    try:
        hostname = socket.gethostname()
    except Exception:
        pass
    data = {"ip": ip, "mac": mac, "hostname": hostname}
    _ROUTER_CACHE["ts"] = now
    _ROUTER_CACHE["data"] = data
    return data


# ─────────────────────────────────────────────────────────────────────────────
# DHCP Reservations (read/write kea-dhcp4.conf)
# ─────────────────────────────────────────────────────────────────────────────

KEA_CONF    = "/etc/kea/kea-dhcp4.conf"
_KEA_LOCK   = threading.Lock()


def _read_kea():
    """Parsed kea-dhcp4.conf; Kea's // # /* */ comments are allowed."""
    if _kea_conf is not None:
        return _kea_conf.read(KEA_CONF)
    with open(KEA_CONF) as f:
        return json.load(f)


def _write_kea(data):
    """Atomic rewrite keeping owner/mode and the leading comment header."""
    if _kea_conf is not None:
        _kea_conf.write(KEA_CONF, data)
        return
    tmp = KEA_CONF + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=4)
    os.replace(tmp, KEA_CONF)


def _kea_leases_healthy():
    """True if Kea's lease manager answers on the control socket.

    An in-process config-reload was observed leaving the daemon alive but
    with 'no current lease manager is available' - every DHCPDISCOVER then
    fails while the service still shows active. lease4-get-all is the same
    probe the dashboard leases view uses, so a broken lease manager is
    detected immediately instead of after clients start timing out.

    Healthy = result 0 (leases listed) or 3 (empty lease DB - every fresh
    install). 1 is an error, 2 'command not supported' (lease_cmds hook not
    loaded); a timeout or socket error means Kea did not answer at all."""
    try:
        resp = kea_command("lease4-get-all")
        result = (resp[0] if resp else {}) if isinstance(resp, list) else (resp or {})
        return isinstance(result, dict) and result.get("result") in (0, 3)
    except Exception:
        return False


class KeaConfigRejected(ValueError):
    """Kea answered config-reload with a non-zero result: it keeps running
    the previous config, so the change did not take effect."""


def _reload_kea():
    """Reload Kea's config via the control socket, then verify the lease
    manager survived; fall back to a full restart if it did not.

    A plain in-process reload can drop the lease manager (see
    _kea_leases_healthy). A restart re-reads the config and re-opens the
    lease file, and is the only reliable recovery - so it is used as the
    fallback whenever the post-reload health check fails.

    Raises KeaConfigRejected (Kea's text) when Kea refuses the new config."""
    try:
        resp = kea_command("config-reload")
    except Exception:
        # Fallback: systemctl reload
        subprocess.run(
            ["systemctl", "reload-or-restart", "kea-dhcp4-server"],
            capture_output=True, text=True, timeout=15
        )
    else:
        result = (resp[0] if resp else {}) if isinstance(resp, list) else (resp or {})
        if not isinstance(result, dict) or result.get("result") != 0:
            code = result.get("result") if isinstance(result, dict) else None
            text = (result.get("text") if isinstance(result, dict) else "") or "no reason given"
            raise KeaConfigRejected(
                "Kea rejected the new config (result %s): %s" % (code, text))
    if _kea_leases_healthy():
        return
    # Lease manager dropped (or reload never landed) - full restart
    subprocess.run(
        ["systemctl", "restart", "kea-dhcp4-server"],
        capture_output=True, text=True, timeout=45
    )
    # The control socket needs a moment after a restart
    import time as _time
    for _ in range(10):
        if _kea_leases_healthy():
            return
        _time.sleep(1)
    raise RuntimeError(
        "Kea reload left the lease manager broken (restart did not recover)")


def _restore_kea_text(text):
    """Put previous kea-dhcp4.conf content back (atomic, owner/mode kept)."""
    st = os.stat(KEA_CONF)
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(KEA_CONF) + ".", suffix=".tmp",
                               dir=os.path.dirname(KEA_CONF))
    try:
        os.fchmod(fd, st.st_mode & 0o7777)
        if (st.st_uid, st.st_gid) != (os.geteuid(), os.getegid()):
            os.fchown(fd, st.st_uid, st.st_gid)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, KEA_CONF)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_reload_kea(data):
    """_write_kea + _reload_kea as one step: when Kea rejects the new config
    the previous file is restored and reloaded, and KeaConfigRejected
    (a ValueError carrying Kea's text) reaches the caller."""
    try:
        with open(KEA_CONF) as f:
            previous = f.read()
    except OSError:
        previous = None
    _write_kea(data)
    try:
        _reload_kea()
    except KeaConfigRejected as exc:
        if previous is None:
            raise
        _restore_kea_text(previous)
        try:
            _reload_kea()
        except Exception as again:
            raise KeaConfigRejected(
                "%s - previous config restored, but its reload failed: %s" % (exc, again))
        raise KeaConfigRejected("%s - previous config restored, nothing changed" % exc)


RESERVATION_MAC_ERROR = ("Invalid MAC address — expected format aa:bb:cc:dd:ee:ff "
                         "(AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff and aabbccddeeff are accepted too)")
_MAC_FORMS = (re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"), re.compile(r"^[0-9a-f]{2}(-[0-9a-f]{2}){5}$"),
              re.compile(r"^[0-9a-f]{4}(\.[0-9a-f]{4}){2}$"), re.compile(r"^[0-9a-f]{12}$"))


def _normalize_mac(raw):
    """aa:bb:cc:dd:ee:ff from the usual spellings (colons, dashes, Cisco
    dots, bare hex; any case; surrounding spaces, quotes or backticks as
    pasted from chats/docs), else None."""
    s = str(raw or "").strip().strip("`'\"\u2018\u2019\u201c\u201d").strip().lower()
    if not any(f.match(s) for f in _MAC_FORMS):
        return None
    h = re.sub(r"[^0-9a-f]", "", s)
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def _validate_reservation(ip, mac, hostname, existing_id=None):
    """Return error string or None (mac: already normalised)."""
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return f"Invalid IP address: {ip}"

    if not mac or not re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac):
        return RESERVATION_MAC_ERROR

    if hostname and not re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$", hostname):
        return "Invalid hostname — letters, numbers and hyphens only"

    return None


def build_reservations():
    """Return all reservations from kea-dhcp4.conf with live ARP status."""
    try:
        kea  = _read_kea()
    except Exception as exc:
        return {"ok": False, "error": str(exc), "reservations": []}

    out = []
    for subnet in kea.get("Dhcp4", {}).get("subnet4", []):
        subnet_id  = subnet.get("id", 1)
        subnet_str = subnet.get("subnet", "")
        for r in subnet.get("reservations", []):
            ip = r.get("ip-address", "")
            if not ip:
                continue
            out.append({
                "id":        f"{subnet_id}_{ip.replace('.','_')}",
                "subnet_id": subnet_id,
                "subnet":    subnet_str,
                "ip":        ip,
                "mac":       r.get("hw-address", "") or "",
                "hostname":  r.get("hostname", "") or "",
                "online":    arp_online(ip),
            })

    return {"ok": True, "reservations": out}


def add_reservation(body):
    ip       = (body.get("ip") or "").strip()
    mac      = _normalize_mac(body.get("mac")) or ""
    hostname = (body.get("hostname") or "").strip()

    err = _validate_reservation(ip, mac, hostname)
    if err:
        raise ValueError(err)

    with _KEA_LOCK:
        kea = _read_kea()
        subnets = kea.get("Dhcp4", {}).get("subnet4", [])
        if not subnets:
            raise ValueError("No subnet4 defined in Kea config")

        # Check for duplicates
        for s in subnets:
            for r in s.get("reservations", []):
                if r.get("ip-address") == ip:
                    raise ValueError(f"IP {ip} is already reserved")
                if r.get("hw-address", "").lower() == mac:
                    raise ValueError(f"MAC {mac} already has a reservation")

        # Add to the first subnet (or whichever contains the IP)
        target = subnets[0]
        for s in subnets:
            net = s.get("subnet", "")
            if net:
                try:
                    if ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(net, strict=False):
                        target = s
                        break
                except ValueError:
                    pass

        entry = {"hw-address": mac, "ip-address": ip}
        if hostname:
            entry["hostname"] = hostname

        target.setdefault("reservations", []).append(entry)
        _write_reload_kea(kea)

    return dict(build_reservations(), mac=mac)


def edit_reservation(body):
    res_id   = (body.get("id") or "").strip()
    mac      = _normalize_mac(body.get("mac")) or ""
    hostname = (body.get("hostname") or "").strip()

    if not res_id:
        raise ValueError("id is required")

    # id format: {subnet_id}_{ip_with_underscores}
    parts = res_id.split("_", 1)
    try:
        subnet_id = int(parts[0])
    except (ValueError, IndexError):
        raise ValueError("Invalid reservation id")
    ip = parts[1].replace("_", ".") if len(parts) > 1 else ""

    err = _validate_reservation(ip, mac, hostname, existing_id=res_id)
    if err:
        raise ValueError(err)

    with _KEA_LOCK:
        kea = _read_kea()
        found = False
        for s in kea.get("Dhcp4", {}).get("subnet4", []):
            if s.get("id") != subnet_id:
                continue
            for r in s.get("reservations", []):
                if r.get("ip-address") == ip:
                    r["hw-address"] = mac
                    if hostname:
                        r["hostname"] = hostname
                    elif "hostname" in r:
                        del r["hostname"]
                    found = True
                    break
            if found:
                break

        if not found:
            raise ValueError(f"Reservation for {ip} not found")

        _write_reload_kea(kea)

    return dict(build_reservations(), mac=mac)


def delete_reservation(body):
    res_id = (body.get("id") or "").strip()
    if not res_id:
        raise ValueError("id is required")

    parts = res_id.split("_", 1)
    try:
        subnet_id = int(parts[0])
    except (ValueError, IndexError):
        raise ValueError("Invalid reservation id")
    ip = parts[1].replace("_", ".") if len(parts) > 1 else ""

    with _KEA_LOCK:
        kea = _read_kea()
        found = False
        for s in kea.get("Dhcp4", {}).get("subnet4", []):
            if s.get("id") != subnet_id:
                continue
            before = s.get("reservations", [])
            after  = [r for r in before if r.get("ip-address") != ip]
            if len(after) < len(before):
                s["reservations"] = after
                found = True
            break

        if not found:
            raise ValueError(f"Reservation for {ip} not found")

        _write_reload_kea(kea)

    return build_reservations()


def kea_reservations():
    """Static reservations defined in kea-dhcp4.conf."""
    try:
        kea = _read_kea()
    except (OSError, ValueError):
        return []
    out = []
    for s in kea.get("Dhcp4", {}).get("subnet4", []):
        for r in s.get("reservations", []):
            ip = r.get("ip-address", "")
            if not ip:
                continue
            out.append({
                "ip": ip,
                "hostname": r.get("hostname", "") or "",
                "mac": r.get("hw-address", "") or r.get("duid", ""),
            })
    return out


_ARP_CACHE = {}


def arp_online(ip):
    """Best-effort ARP reachability check for a static IP."""
    if not ip:
        return False
    now = time.time()
    cached = _ARP_CACHE.get(ip)
    if cached and now - cached[0] < 30:
        return cached[1]
    online = False
    try:
        proc = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=5)
        for line in proc.stdout.splitlines():
            if not line.startswith(ip):
                continue
            online = "lladdr" in line and not any(
                s in line for s in ("FAILED", "INCOMPLETE", "noarp")
            )
            break
    except Exception:
        pass
    _ARP_CACHE[ip] = (now, online)
    return online


def build_leases():
    now = int(time.time())
    try:
        response = kea_command("lease4-get-all")
    except Exception as exc:
        return {"ok": False, "error": str(exc), "leases": []}

    entry = response[0] if isinstance(response, list) and response else response
    if not isinstance(entry, dict):
        return {"ok": True, "leases": []}

    result_code = entry.get("result", 0)
    text = entry.get("text", "")
    if result_code in (1, 2):
        return {"ok": False, "error": text or "Kea returned an error", "leases": []}

    arguments = entry.get("arguments")
    raw_leases = arguments.get("leases", []) if isinstance(arguments, dict) else []
    banned_ips = {b["ip"] for b in _dnsf.load_bans()}

    leases = []
    lease_map = {}
    for lease in raw_leases:
        state = int(lease.get("state", STATE_ACTIVE))
        if state == STATE_EXPIRED:
            continue
        valid = int(lease.get("valid-lft") or lease.get("valid-lifetime") or 0)
        cltt = int(lease.get("cltt") or 0)
        expires = cltt + valid
        # 2026-11-08: Kea's memfile flips a lease to expired-reclaimed
        # (state 2) only lazily - a dead client's lease can sit at state 0
        # long past its expiry and show as a live client forever. Judge by
        # the lease's own clock: a lease past expiry is gone, whatever the
        # state byte says. (Live clients renew at T1, long before expiry.)
        if expires and expires <= now:
            continue
        mac = lease.get("hw-address", "") or ""
        vendor = oui_vendor(mac)
        item = {
            "ip": lease.get("ip-address", ""),
            "hostname": lease.get("hostname", "") or "",
            "mac": mac,
            "vendor": vendor,
            "os": vendor_os(vendor, lease.get("hostname", "") or ""),
            "state": state,
            "type": lease.get("type", 0),
            "expires": expires,
            "last_seen": cltt,
            "remaining": max(0, expires - now),
            "banned": lease.get("ip-address", "") in banned_ips,
            "static": False,
            # real ARP presence (cached 30s), not an assumption: a lease
            # says "holds an address", not "is on the network right now"
            "online": arp_online(lease.get("ip-address", "")),
        }
        leases.append(item)
        lease_map[item["ip"]] = item

    reserved_ips = set()
    for r in kea_reservations():
        reserved_ips.add(r["ip"])
        existing = lease_map.get(r["ip"])
        if existing:
            existing["static"] = True
            if not existing["hostname"] and r["hostname"]:
                existing["hostname"] = r["hostname"]
                existing["os"] = vendor_os(existing["vendor"], r["hostname"])
            continue
        vendor = oui_vendor(r["mac"])
        online = arp_online(r["ip"])
        leases.append({
            "ip": r["ip"],
            "hostname": r["hostname"],
            "mac": r["mac"],
            "vendor": vendor,
            "os": vendor_os(vendor, r["hostname"]),
            "state": STATE_ACTIVE,
            "type": 0,
            "expires": None,
            "last_seen": None,
            "remaining": None,
            "banned": r["ip"] in banned_ips,
            "static": True,
            "online": online,
        })

    router = router_static()
    if router["ip"] and router["ip"] not in reserved_ips:
        existing = lease_map.get(router["ip"])
        if existing:
            existing["static"] = True
            if not existing["hostname"]:
                existing["hostname"] = router["hostname"]
        else:
            vendor = oui_vendor(router["mac"])
            leases.append({
                "ip": router["ip"],
                "hostname": router["hostname"],
                "mac": router["mac"],
                "vendor": vendor,
                "os": vendor_os(vendor, router["hostname"]),
                "state": STATE_ACTIVE,
                "type": 0,
                "expires": None,
                "last_seen": None,
                "remaining": None,
                "banned": False,
                "static": True,
                "online": True,
            })

    return {"ok": True, "leases": leases}


# --- System services (systemd) --------------------------------------------

SERVICE_UNIT_RE = re.compile(r"^[A-Za-z0-9@._-]+\.service$")
PROTECTED_SERVICES = {"nginx.service"}
ALLOWED_SERVICE_ACTIONS = {"start", "stop", "restart", "reload"}


# Services that conflict with Tuxwall's core stack and must NOT run on a
# gateway. The unified installer disables them on fresh installs, but an
# apt upgrade or
# a dependency package (libvirt pulls dnsmasq in, etc.) can quietly bring
# them back. This table drives the dashboard banner warning; the backend
# reports the live intersection so the client never hardcodes the list.
KNOWN_CONFLICT_SERVICES = {
    "systemd-resolved.service": (
        "systemd-resolved",
        "it binds ::1:53 and evicts unbound's IPv6 listener, breaking LAN "
        "IPv6 DNS. Disable it: sudo systemctl disable --now systemd-resolved"),
    "dnsmasq.service": (
        "dnsmasq",
        "it binds ports 53 and 67, conflicting with unbound (DNS) and kea "
        "(DHCP). Disable it: sudo systemctl disable --now dnsmasq"),
    "isc-dhcp-server.service": (
        "isc-dhcp-server",
        "it binds port 67, conflicting with kea (DHCP). Disable it: "
        "sudo systemctl disable --now isc-dhcp-server"),
}


def list_system_services():
    proc = subprocess.run(
        ["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager"],
        capture_output=True, text=True, timeout=20,
    )
    services = []
    for line in proc.stdout.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 5:
            continue
        unit, load, active, sub, desc = parts
        services.append({
            "unit": unit,
            "load": load,
            "active": active,
            "sub": sub,
            "desc": desc.strip(),
        })

    def sort_key(s):
        rank = 0 if s["active"] == "failed" else (1 if s["active"] == "active" else 2)
        return (rank, s["unit"])

    services.sort(key=sort_key)
    active_units = {s["unit"] for s in services if s["active"] == "active"}
    conflicts = [
        {"unit": unit, "label": label, "warning": msg}
        for unit, (label, msg) in KNOWN_CONFLICT_SERVICES.items()
        if unit in active_units
    ]
    try:
        essential = build_essential_services()
    except Exception as exc:
        print("[services] essential list: %r" % (exc,), flush=True)
        essential = None
    return {"ok": True, "services": services, "conflicts": conflicts, "essential": essential}


# The essential services (core_services.py: one list for the Overview card,
# the Home Assistant summary, the AI facts and the "not running" incidents),
# with svc_health's active problems as "Degraded". One systemctl call per
# ESSENTIAL_TTL; a service action drops the cache.
ESSENTIAL_TTL = 5
_ESSENTIAL_LOCK = threading.Lock()
_ESSENTIAL_CACHE = {"at": 0.0, "data": None}


def _svc_health_active_units():
    if _alg._SVC_HEALTH is None:
        return []
    with _alg._SVC_HEALTH_LOCK:
        active = dict(_alg._SVC_HEALTH.active)
    return [{"unit": p.unit, "key": k, "title": p.title} for k, p in sorted(active.items())]


def build_essential_services(max_age=ESSENTIAL_TTL):
    if _cs is None:
        return None
    now = time.time()
    with _ESSENTIAL_LOCK:
        if _ESSENTIAL_CACHE["data"] is not None and now - _ESSENTIAL_CACHE["at"] < max_age:
            return _ESSENTIAL_CACHE["data"]
    data = _cs.collect(problems=_svc_health_active_units(), now=now)
    with _ESSENTIAL_LOCK:
        _ESSENTIAL_CACHE.update(at=now, data=data)
    return data


def service_action(unit, action):
    unit = (unit or "").strip()
    action = (action or "").strip()
    if action not in ALLOWED_SERVICE_ACTIONS:
        raise ValueError("Unsupported action: {}".format(action))
    if not SERVICE_UNIT_RE.match(unit):
        raise ValueError("Invalid unit name")
    if unit in PROTECTED_SERVICES and action in ("stop", "restart"):
        raise ValueError("{} is protected (it serves this dashboard)".format(unit))
    proc = subprocess.run(
        ["systemctl", action, unit],
        capture_output=True, text=True, timeout=45,
    )
    with _ESSENTIAL_LOCK:
        _ESSENTIAL_CACHE["at"] = 0.0
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise ValueError(detail[-1] if detail else "systemctl {} failed".format(action))
    return {"ok": True}


def build_status():
    return {
        "ok": True,
        "hostname": os.uname().nodename,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "load": [round(x, 2) for x in os.getloadavg()],
        "services": {
            "kea-dhcp4": service_active("kea-dhcp4-server"),
            "unbound": service_active("unbound"),
            "ufw": service_active("ufw"),
            "crowdsec": service_active("crowdsec"),
            "wg-quick@wg0": service_active("wg-quick@wg0"),
            "netplan": service_active("systemd-networkd"),
        },
    }


def build_dns():
    def run_control(args):
        try:
            proc = subprocess.run(
                ["unbound-control"] + args,
                capture_output=True, text=True, timeout=10,
            )
            if proc.returncode != 0:
                raise RuntimeError((proc.stderr or "unbound-control failed").strip())
            return proc.stdout
        except Exception as exc:
            raise RuntimeError(str(exc))

    try:
        stdout = run_control(["stats_noreset"])
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    stats = {}
    for line in stdout.splitlines():
        key, _, value = line.partition("=")
        if key:
            stats[key] = value

    extended = any(k.startswith("num.answer.rcode.") for k in stats)

    def num(key, default=0):
        try:
            return float(stats.get(key, default))
        except (TypeError, ValueError):
            return default

    queries = num("total.num.queries")
    hits = num("total.num.cachehits")
    misses = num("total.num.cachemiss")
    hitrate = hits / (hits + misses) if (hits + misses) else 0.0

    def breakdown(prefix):
        items = []
        for key, value in stats.items():
            if key.startswith(prefix) and not key.endswith(".other"):
                label = key[len(prefix):]
                try:
                    items.append({"label": label, "count": int(value)})
                except (TypeError, ValueError):
                    pass
        items.sort(key=lambda x: x["count"], reverse=True)
        return items

    qtypes = breakdown("num.query.type.")[:12]
    rcodes = breakdown("num.answer.rcode.")

    status = {}
    try:
        for line in run_control(["status"]).splitlines():
            key, _, value = line.partition(": ")
            if key:
                status[key] = value
    except Exception:
        pass

    uptime = 0
    try:
        uptime = int(status.get("uptime", "0").split()[0])
    except (ValueError, IndexError):
        pass

    return {
        "ok": True,
        "version": status.get("version", ""),
        "threads": status.get("threads", ""),
        "uptime": uptime,
        "totals": {
            "queries": int(queries),
            "cachehits": int(hits),
            "cachemiss": int(misses),
            "hitrate": round(hitrate, 4),
            "prefetch": int(num("total.num.prefetch")),
            "recursivereplies": int(num("total.num.recursivereplies")),
            "avg_recursion_ms": round(num("total.recursion.time.avg"), 2),
            "tcp": int(num("num.query.tcp")),
            # unbound has no num.query.udp counter (the field was always 0):
            # every query that did not come in over TCP/TLS came in over UDP
            "udp": int(num("num.query.udp")) if "num.query.udp" in stats
            else max(0, int(queries) - int(num("num.query.tcp"))),
            "ipv6": int(num("num.query.ipv6")),
            "unwanted": int(num("unwanted.queries")),
            "nxdomain": int(num("num.answer.rcode.NXDOMAIN")),
        },
        "extended": extended,
        "caches": {
            "rrset_count": int(num("rrset.cache.count")),
            # bytes in use: unbound reports mem.cache.rrset / mem.cache.message
            # (no *.cache.size keys exist, so both bars were always empty)
            "rrset_size": int(num("rrset.cache.size") or num("mem.cache.rrset")),
            "msg_count": int(num("msg.cache.count")),
            "msg_size": int(num("msg.cache.size") or num("mem.cache.message")),
            "key_count": int(num("key.cache.count")),
        },
        "qtypes": qtypes,
        "rcodes": rcodes,
    }


# --- Local domains (Unbound local-data) ------------------------------------
DOMAINS_CONF_PATH = "/etc/tuxwall/domains.json"
DOMAINS_UNBOUND_CONF = "/var/lib/unbound/local-domains.conf"
DOMAINS_INCLUDE = "/etc/unbound/unbound.conf.d/98-local-domains.conf"
DOMAIN_LOCK = threading.Lock()

DOMAIN_NAME_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"
)


def valid_domain_name(name):
    """Lowercase, strip trailing dot, require at least one label + TLD."""
    name = (name or "").strip().lower().rstrip(".")
    if not name or len(name) > 253:
        return None
    if not DOMAIN_NAME_RE.match(name):
        return None
    return name


def _valid_domain_port(port):
    port = str(port or "").strip()
    if not port:
        return None
    if not port.isdigit() or not (1 <= int(port) <= 65535):
        return False
    return int(port)


def load_domains():
    try:
        with open(DOMAINS_CONF_PATH, "r") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def save_domains(domains):
    os.makedirs(os.path.dirname(DOMAINS_CONF_PATH), exist_ok=True)
    tmp = DOMAINS_CONF_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(domains, f, indent=2)
    os.replace(tmp, DOMAINS_CONF_PATH)


def write_domains_unbound_conf(domains):
    lines = [
        "# Generated by the tuxwall Local Domains page - DO NOT EDIT",
        "# {} local domains".format(len(domains)),
        "server:",
    ]
    for d in sorted(domains, key=lambda x: x["domain"]):
        rrtype = "AAAA" if d.get("v6") else "A"
        lines.append('    local-zone: "{}." static'.format(d["domain"]))
        lines.append('    local-data: "{}. IN {} {}"'.format(d["domain"], rrtype, d["ip"]))
    os.makedirs(os.path.dirname(DOMAINS_UNBOUND_CONF), exist_ok=True)
    tmp = DOMAINS_UNBOUND_CONF + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, DOMAINS_UNBOUND_CONF)

    # make sure unbound includes the generated file
    os.makedirs(os.path.dirname(DOMAINS_INCLUDE), exist_ok=True)
    body = 'include: "{}"\n'.format(DOMAINS_UNBOUND_CONF)
    try:
        with open(DOMAINS_INCLUDE, "r") as f:
            existing = f.read()
    except OSError:
        existing = ""
    if body not in existing:
        with open(DOMAINS_INCLUDE, "w") as f:
            f.write("# Managed by the tuxwall Local Domains page - DO NOT EDIT\n")
            f.write("server:\n")
            f.write(body)


def _read_conf():
    try:
        with open(DOMAINS_UNBOUND_CONF, "r") as f:
            return f.read()
    except OSError:
        return None


def _domains_reload_or_rollback(domains, prev_conf):
    """Apply the unbound conf and reload; restore the old conf on failure."""
    write_domains_unbound_conf(domains)
    try:
        reload_unbound()
    except Exception as exc:
        if prev_conf is not None:
            with open(DOMAINS_UNBOUND_CONF, "w") as f:
                f.write(prev_conf)
        raise RuntimeError(str(exc))


def _domain_entry_from_payload(body, existing=None):
    name = valid_domain_name(body.get("domain"))
    if not name:
        return None, "Invalid domain name (use e.g. plex.example.com)."
    ip = (body.get("ip") or "").strip()
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None, "Invalid IP address."
    port = _valid_domain_port(body.get("port"))
    if port is False:
        return None, "Port must be a number from 1 to 65535."
    entry = {
        "id": (existing or {}).get("id") or uuid4().hex[:8],
        "domain": name,
        "ip": ip,
        "port": port,
        "note": (body.get("note") or "").strip(),
        "v6": addr.version == 6,
    }
    return entry, None


UNBOUND_SCAN_PATHS = ("/etc/unbound/unbound.conf.d", "/etc/unbound/unbound.conf")
UNBOUND_SCAN_EXCLUDE = {"local-domains.conf", "blocklist.conf", "client-bans.conf"}

LOCAL_DATA_RE = re.compile(r'local-data:\s*"([^"]+)"')
LOCAL_ZONE_RE = re.compile(r'local-zone:\s*"([^"]+)"\s+\S+')
DNS_RECORD_RE = re.compile(
    r"^(?P<name>\S+)\s+IN\s+(?P<rrtype>A|AAAA)\s+(?P<ip>\S+)$"
)


def unbound_conf_files():
    """Unbound config files that tuxwall does not manage."""
    files = []
    for base in UNBOUND_SCAN_PATHS:
        if os.path.isfile(base):
            files.append(base)
        elif os.path.isdir(base):
            try:
                for fn in sorted(os.listdir(base)):
                    if fn.endswith(".conf") and fn not in UNBOUND_SCAN_EXCLUDE:
                        files.append(os.path.join(base, fn))
            except OSError:
                pass
    return files


def discover_local_domains():
    """Parse local-data records from unbound config files that are not managed
    by tuxwall (everything outside /var/lib/unbound/local-domains.conf). Each
    entry carries enough info to remove it from its source file."""
    records = {}
    for path in unbound_conf_files():
        try:
            with open(path, "r") as f:
                lines = f.readlines()
        except OSError:
            continue
        for idx, raw in enumerate(lines):
            m = LOCAL_DATA_RE.search(raw)
            if not m:
                continue
            rec = DNS_RECORD_RE.match(m.group(1).strip())
            if not rec:
                continue
            domain = rec.group("name").rstrip(".").lower()
            if domain in records:
                continue
            records[domain] = {
                "id": "u_" + domain,
                "domain": domain,
                "ip": rec.group("ip"),
                "port": None,
                "note": "",
                "rrtype": rec.group("rrtype"),
                "v6": rec.group("rrtype") == "AAAA",
                "managed": False,
                "source_file": path,
                "line": idx,
            }
    return list(records.values())


def _zones_in_use(lines):
    """Set of zone names still referenced by local-data records in lines."""
    used = set()
    for raw in lines:
        m = LOCAL_DATA_RE.search(raw)
        if not m:
            continue
        rec = DNS_RECORD_RE.match(m.group(1).strip())
        if not rec:
            continue
        dom = rec.group("name").rstrip(".").lower()
        parts = dom.split(".")
        for i in range(len(parts)):
            used.add(".".join(parts[i:]))
    return used


def remove_unbound_local_data(path, domains_to_remove):
    """Remove local-data lines (and any local-zone left with no records) from
    an unbound config file. Returns the original file contents when changed so
    a caller can restore them, or None when nothing changed."""
    try:
        with open(path, "r") as f:
            original = f.read()
    except OSError:
        return None
    lines = original.splitlines(keepends=True)
    targets = set(domains_to_remove)
    new_lines = []
    for raw in lines:
        m = LOCAL_DATA_RE.search(raw)
        if m:
            rec = DNS_RECORD_RE.match(m.group(1).strip())
            if rec and rec.group("name").rstrip(".").lower() in targets:
                continue
        new_lines.append(raw)
    kept = _zones_in_use(new_lines)
    new_lines = [
        raw for raw in new_lines
        if not (LOCAL_ZONE_RE.search(raw)
                and LOCAL_ZONE_RE.search(raw).group(1).rstrip(".") not in kept)
    ]
    result = "".join(new_lines)
    if result == original:
        return None
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(result)
    os.replace(tmp, path)
    return original


def restore_unbound_local_data(path, original):
    if original is None:
        return
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(original)
    os.replace(tmp, path)


def build_domains():
    managed = load_domains()
    managed_names = {d["domain"] for d in managed}
    discovered = [
        d for d in discover_local_domains()
        if d["domain"] not in managed_names
    ]
    return {
        "ok": True,
        "domains": [dict(d, managed=True) for d in managed] + discovered,
    }


def add_domain(body):
    with DOMAIN_LOCK:
        entry, err = _domain_entry_from_payload(body)
        if err:
            return {"ok": False, "error": err}
        domains = load_domains()
        if any(d["domain"] == entry["domain"] for d in domains):
            return {"ok": False, "error": "Domain already exists."}
        prev = _read_conf()
        domains.append(entry)
        save_domains(domains)
        try:
            _domains_reload_or_rollback(domains, prev)
        except Exception as exc:
            save_domains([d for d in domains if d["id"] != entry["id"]])
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "domains": build_domains()["domains"]}


def update_domain(body):
    with DOMAIN_LOCK:
        did = (body.get("id") or "").strip()
        domains = load_domains()
        idx = next((i for i, d in enumerate(domains) if d["id"] == did), None)
        if idx is None:
            return {"ok": False, "error": "Domain not found."}
        entry, err = _domain_entry_from_payload(body, existing=domains[idx])
        if err:
            return {"ok": False, "error": err}
        if any(d["domain"] == entry["domain"] and d["id"] != did for d in domains):
            return {"ok": False, "error": "Domain already exists."}
        prev_domains = list(domains)
        prev_conf = _read_conf()
        domains[idx] = entry
        save_domains(domains)
        try:
            _domains_reload_or_rollback(domains, prev_conf)
        except Exception as exc:
            save_domains(prev_domains)
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "domains": build_domains()["domains"]}


def delete_domain(body):
    with DOMAIN_LOCK:
        did = (body.get("id") or "").strip()
        if did.startswith("u_"):
            name = did[2:]
            src = next((d for d in discover_local_domains() if d["id"] == did), None)
            if not src:
                return {"ok": False, "error": "Domain not found."}
            prev_src = remove_unbound_local_data(src["source_file"], [name])
            if prev_src is None:
                return {"ok": False, "error": "Domain not found in source file."}
            try:
                reload_unbound()
            except Exception as exc:
                restore_unbound_local_data(src["source_file"], prev_src)
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "domains": build_domains()["domains"]}
        domains = load_domains()
        if not any(d["id"] == did for d in domains):
            return {"ok": False, "error": "Domain not found."}
        prev_domains = list(domains)
        prev_conf = _read_conf()
        domains = [d for d in domains if d["id"] != did]
        save_domains(domains)
        try:
            _domains_reload_or_rollback(domains, prev_conf)
        except Exception as exc:
            save_domains(prev_domains)
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "domains": build_domains()["domains"]}


def import_domain(body):
    """Adopt a discovered local-data record into the tuxwall-managed list."""
    with DOMAIN_LOCK:
        name = valid_domain_name(body.get("domain"))
        if not name:
            return {"ok": False, "error": "Invalid domain name (use e.g. plex.example.com)."}
        src = next(
            (d for d in discover_local_domains() if d["domain"] == name), None
        )
        if not src:
            return {"ok": False, "error": "Domain not found in unbound config files."}
        entry, err = _domain_entry_from_payload(body)
        if err:
            return {"ok": False, "error": err}
        domains = load_domains()
        if any(d["domain"] == entry["domain"] for d in domains):
            return {"ok": False, "error": "Domain already exists."}
        prev_domains = list(domains)
        prev_conf = _read_conf()
        prev_src = remove_unbound_local_data(src["source_file"], [name])
        domains.append(entry)
        save_domains(domains)
        try:
            _domains_reload_or_rollback(domains, prev_conf)
        except Exception as exc:
            save_domains(prev_domains)
            restore_unbound_local_data(src["source_file"], prev_src)
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "domains": build_domains()["domains"]}


def import_all_domains():
    """Adopt every discovered local-data record into the managed list."""
    with DOMAIN_LOCK:
        domains = load_domains()
        managed_names = {d["domain"] for d in domains}
        discovered = [
            d for d in discover_local_domains()
            if d["domain"] not in managed_names
        ]
        if not discovered:
            return {"ok": True, "domains": build_domains()["domains"], "imported": 0}
        prev_domains = list(domains)
        prev_conf = _read_conf()
        prev_sources = {}
        for d in discovered:
            path = d["source_file"]
            prev_sources[path] = remove_unbound_local_data(path, [d["domain"]])
        for d in discovered:
            domains.append({
                "id": uuid4().hex[:8],
                "domain": d["domain"],
                "ip": d["ip"],
                "port": None,
                "note": "",
                "v6": d["v6"],
            })
        save_domains(domains)
        try:
            _domains_reload_or_rollback(domains, prev_conf)
        except Exception as exc:
            save_domains(prev_domains)
            for path, original in prev_sources.items():
                restore_unbound_local_data(path, original)
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "domains": build_domains()["domains"], "imported": len(discovered)}


def build_interfaces():
    try:
        names = os.listdir("/sys/class/net")
    except OSError:
        names = []
    interfaces = []
    for name in sorted(names):
        if name == "lo":
            continue
        state = ""
        try:
            with open(os.path.join("/sys/class/net", name, "operstate")) as f:
                state = f.read().strip()
        except OSError:
            pass
        interfaces.append({"name": name, "up": state == "up"})
    return {"ok": True, "interfaces": interfaces}


# --- Firewall (ufw rules, reorder, confirm-or-revert, baseline, guard + snapshots, findings/edit/hits): www/includes/firewall.py 
import firewall as _fw  # noqa: E402
_fw.bind(_Globals(globals()))


# --- CrowdSec (panel + decisions cache, bans, custom banlist sync, bouncer enforcement, allowlists): www/includes/crowdsec.py 
import crowdsec as _crowd  # noqa: E402
_crowd.bind(_Globals(globals()))


# (stays here: crowdsec.py and the rest of this file use it)
def _parse_iso(ts):
    if not ts:
        return None
    text = str(ts).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


# --- Community (tuxwall.org: bans list, registration, auto-ban, reporting queue, settings): www/includes/community.py 
import community as _com  # noqa: E402
_com.bind(_Globals(globals()))


# Protected infrastructure ranges (keep in sync with the collector and
# nginx/tuxwall-org.conf for the CF part). Never locally banned from
# COMMUNITY intel: community-auto bans every listed IP regardless of tier,
# so a poisoned feed entry here would cut this box off from tuxwall.org,
# every CF-fronted SaaS (opencode.ai included) or the model API. Locally
# OBSERVED attacks from these ranges are still handled by the normal
# canary/honeypot path - only remote feed enforcement skips them.
# 3.2.4: consumers also honor the collector-published list
# (docs/whitelist-design.md) - protection updates need no client release.
PROTECTED_NETS = tuple(ipaddress.ip_network(n) for n in (
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/13",
    "104.24.0.0/14", "108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18",
    "162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "160.79.104.0/24",     # Anthropic api.anthropic.com (not CF-fronted)
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
))
# Public DNS / NTP (the collector's INFRA_NETS): remote community intel and
# the deception layer never ban or report them - a forged feed entry would
# cut DNS for every client that uses them directly. 2026-12-08: also local,
# so this no longer depends on the collector-published list, and the IPv6
# resolvers were missing on both sides. Not part of PROTECTED_NETS: the
# admin's own banlist and allowlist checks keep their meaning.
COMMUNITY_INFRA_NETS = tuple(ipaddress.ip_network(n) for n in (
    "1.1.1.0/24", "1.0.0.0/24", "8.8.8.0/24", "8.8.4.0/24",
    "9.9.9.0/24", "149.112.112.0/24", "208.67.222.0/24", "208.67.220.0/24",
    "162.159.200.0/24", "216.239.32.0/19",
    "2001:4860:4860::/64", "2620:fe::/48", "2620:119:35::/64", "2620:119:53::/64",
    "2001:4860:4806::/48",
))


def _ip_in_published(value, networks):
    """True when `value` falls in a collector-published protected range."""
    try:
        addr = _plain_ip(ipaddress.ip_address(str(value)))
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _ip_in_protected(value, community=False):
    """In PROTECTED_NETS (CDN / model API); community=True: also the public
    DNS / NTP ranges (COMMUNITY_INFRA_NETS) - remote feed and deception."""
    try:
        addr = _plain_ip(ipaddress.ip_address(str(value)))
    except ValueError:
        return False
    nets = PROTECTED_NETS + COMMUNITY_INFRA_NETS if community else PROTECTED_NETS
    return any(addr in net for net in nets)


def _plain_ip(addr):
    """IPv4 written as IPv6 (::ffff:a.b.c.d, NAT64 64:ff9b::a.b.c.d) -> IPv4,
    so range and set checks cannot be sidestepped by the notation."""
    if addr.version == 6:
        if addr.ipv4_mapped:
            return addr.ipv4_mapped
        if addr in _NAT64_NET:
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


# Community auto-ban (community.py): its record file stays here (BLOCKLIST_DIR at import time)
COMMUNITY_AUTO_ADDED = os.path.join(BLOCKLIST_DIR, "community-auto-added.json")


# --- Security feed (attack map / event window from ufw + IDS logs, geo, Hits over time): www/includes/security_feed.py 
import security_feed as _sec  # noqa: E402
_sec.bind(_Globals(globals()))


# Security feed (security_feed.py): geo paths stay here (BLOCKLIST_DIR at import time), UFW_LOG is used across this file
GEO_DB_PATH = os.path.join(BLOCKLIST_DIR, "dbip-city-lite.mmdb")


GEO_ASN_DB_PATH = os.path.join(BLOCKLIST_DIR, "dbip-asn-lite.mmdb")


GEO_CACHE_FILE = os.path.join(BLOCKLIST_DIR, "geo_cache.json")


UFW_LOG = "/var/log/ufw.log"


# --- AI assistant (LLM settings + model list, security facts/context, AI chat, AI threat summary): www/includes/ai_assist.py 
import ai_assist as _ai  # noqa: E402
_ai.bind(_Globals(globals()))


# --- Deception layer (honeypot, OpenCanary, never-ban guard): www/includes/deception.py --------
import deception as _dec  # noqa: E402
_dec.bind(_Globals(globals()))

# --- Repeat-offender auto-ban (Top Attackers, 3.6.0): www/includes/autoban.py ----------
import autoban as _ab  # noqa: E402
_ab.bind(_Globals(globals()))


# (community.py reads it as _host.TUXWALL_VERSION; tuxwall-tripwire-restore seds this line)
# Tuxwall version sent with every community report/registration. tuxwall.org
# refuses reports from below MIN_REPORTER_VERSION (3.2.4) - that release is
# the one that stops consumers from ever banning Cloudflare edge IPs.
# Keep in sync with pkg/DEBIAN/control.
TUXWALL_VERSION = "3.6.3"


# Report queue (community.py): its files stay here (BLOCKLIST_DIR at import time)
REPORT_QUEUE_FILE = os.path.join(BLOCKLIST_DIR, "report-queue.json")


# (community.py)
# Maintenance pause (key rotation): while this file exists - and is younger
# than REPORT_PAUSE_MAX_AGE, so a forgotten file can't silence reporting
# for good - the worker sends nothing; reports keep queueing.
REPORT_PAUSE_FILE = os.path.join(BLOCKLIST_DIR, "report-queue.pause")


RECENT_WAN_FILE = os.path.join(BLOCKLIST_DIR, "recent-wan-ips.json")
RECENT_WAN_MAX = 5
RECENT_WAN_LOCK = threading.Lock()


def _recent_wan_ips():
    """The last few WAN addresses this router held (both families)."""
    try:
        with open(RECENT_WAN_FILE) as f:
            data = json.load(f)
        if isinstance(data, list):
            return [str(a) for a in data if isinstance(a, str)][:RECENT_WAN_MAX]
    except (OSError, ValueError):
        pass
    return []


def _record_recent_wan():
    """Track the last few WAN addresses (both families).

    The watcher's self-guard only knows the CURRENT address; on a dynamic
    WAN the engine can still self-capture the just-rotated-away address,
    and that stale self-report must not reach the community list either
    (observed live: an engine self-capture survived on the public list for
    five days after the purge). Current addresses go first, then whatever
    history the file holds, deduped, capped."""
    now = [a for a in (_dec._honey_wan_ip(), _dec._honey_wan6()) if a]
    try:
        with RECENT_WAN_LOCK:
            merged = []
            for a in now + _recent_wan_ips():
                if a and a not in merged:
                    merged.append(a)
            merged = merged[:RECENT_WAN_MAX]
            try:
                with open(RECENT_WAN_FILE, "w") as f:
                    json.dump(merged, f, indent=2)
            except OSError:
                pass  # best-effort; the in-memory guard still applies
    except Exception:
        pass


def _is_own_or_recent_wan(ip):
    """True for any WAN address this router currently holds - or recently
    held. Used by every report path so no self-capture (current or
    rotated-away) is ever reported to the community list."""
    return ip and ip in set(_recent_wan_ips()) | {_dec._honey_wan_ip(), _dec._honey_wan6()}


# (deception.py) stays here: BLOCKLIST_DIR at import time
CANARY_TOKEN_FILE = os.path.join(BLOCKLIST_DIR, "canary-token")


# --- Tripwire (status, health, history, settings, trip/resolve/recovery through the CLI): www/includes/tripwire_api.py 
import tripwire_api as _tw  # noqa: E402
_tw.bind(_Globals(globals()))


# Community reporting policy (community.py): this state file stays here (BLOCKLIST_DIR at import time)
BAN_REPORT_STATE = os.path.join(BLOCKLIST_DIR, "reported-decisions.json")


# --- IDS (Suricata alerts + rule suppression, Zeek views, QUIC, evidence for ban reports): www/includes/ids.py 
import ids as _ids  # noqa: E402
_ids.bind(_Globals(globals()))


# --- AIDE file integrity (status, nightly result, manual check): www/includes/integrity.py 
import integrity as _aide  # noqa: E402
_aide.bind(_Globals(globals()))


# Honeypot (deception.py): its settings file stays here (BLOCKLIST_DIR at import time)
HONEY_CONF_FILE = os.path.join(BLOCKLIST_DIR, "honeypot.json")


# --- Network portability (2026-11-10 audit #10) ---------------------------
# /etc/tuxwall/network.json: an optional, hand-written override (advanced /
# unsupported, see the README) - nothing in TuxWall writes it and the root
# scripts ignore it. Keys read by the dashboard: wan_iface (wan.py),
# lan_subnets, lan_ifaces (alerts_glue), lan_address (wireguard). Absent (the
# normal case) = derived from interfaces.json and the live box, never a
# hardcoded guess. The interface roles live in /etc/tuxwall/interfaces.json.
NETWORK_CONF = "/etc/tuxwall/network.json"


def _net_conf():
    try:
        with open(NETWORK_CONF) as f:
            return json.load(f)
    except Exception:
        return {}


# The WAN lookups that were here (_detect_wan_iface, get_wan_ip, get_wan_interface, and _wan_info,
# _wan_ifname, _wan_iface further down): www/includes/wan.py - one rule since 3.6.0 step 3b.


def _lan_subnets():
    """Private subnets the router serves (LAN, VLANs, VPN) — never the
    WAN. Used by the honeypot LAN guard, the tarpit, and anywhere that
    used to hardcode 192.168.1.0/24."""
    conf = _net_conf()
    if conf.get("lan_subnets"):
        return [ipaddress.ip_network(str(n))
                for n in conf["lan_subnets"] if n]
    # dynamic: every private subnet on every non-WAN interface (every WAN and WAN port,
    # and VLANs on them: a modem's address on the PPPoE port is not LAN)
    wans = _wan.wan_devices_all()
    nets = []
    try:
        out = subprocess.run(["ip", "-o", "addr", "show"],
                             capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            iface = parts[1]
            if iface == "lo" or iface in wans or any(iface.startswith(w + ".") for w in wans):
                continue
            cidr = parts[3]
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if net.is_private and not net.is_loopback and not net.is_link_local:
                    if net not in nets:
                        nets.append(net)
            except ValueError:
                continue
    except Exception:
        pass
    # loopback always counts as "ours"
    nets.append(ipaddress.ip_network("127.0.0.0/8"))
    return nets


# --- WireGuard / VPN (wg0 config, peers, routing/DNS glue, firewall rules): www/includes/wireguard.py 
import wireguard as _wgm  # noqa: E402
_wgm.bind(_Globals(globals()))


# WireGuard (wireguard.py): its state file stays here (BLOCKLIST_DIR at import time)
WG_STATE_FILE = os.path.join(BLOCKLIST_DIR, "wireguard.json")


# --- DNS filtering (blocklists + catalog, whitelist, client bans, RPZ entries/feeds/activity/import): www/includes/dnsfilter.py 
import dnsfilter as _dnsf  # noqa: E402
_dnsf.bind(_Globals(globals()))
# --- Blocklists > Activity (blocked vs answered over time, top domains / devices): www/includes/dns_activity.py
import dns_activity as _dnsa  # noqa: E402
_dnsa.bind(_Globals(globals()))


# (stays here: used across this file)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


# (stays here: DNS settings, WireGuard and the DNS filter call it)
def reload_unbound():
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


# RPZ (dnsfilter.py): its files stay here (BLOCKLIST_DIR at import time)
RPZ_ENTRIES_FILE = os.path.join(BLOCKLIST_DIR, "rpz.json")


RPZ_FEEDS_FILE = os.path.join(BLOCKLIST_DIR, "rpz-feeds.json")


# (stays here: the firewall, WireGuard, deception and DNS-filter code all call it)
def _ufw(args):
    flat = []
    for arg in args:
        if " " in arg:
            flat.extend(arg.split())
        else:
            flat.append(arg)
    proc = subprocess.run(
        ["ufw"] + flat, capture_output=True, text=True, timeout=30
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "ufw failed").strip())


UI_CONF_FILE = "/etc/tuxwall/ui.json"
THEMES_DIR = "/var/www/html/themes"

# ---- Web authentication ----
AUTH_FILE = "/etc/tuxwall/auth.json"
SESSION_COOKIE = "tuxwall_session"


_LOOPBACK_PEERS = ("127.0.0.1", "::1", "::ffff:127.0.0.1")


def _request_is_tls(headers, peer):
    """True when the browser reached nginx over HTTPS: X-Forwarded-Proto
    (nginx sets it from $scheme), trusted only from the local proxy
    (loopback peer) - a header from anyone else proves nothing."""
    if peer not in _LOOPBACK_PEERS:
        return False
    try:
        proto = (headers.get("X-Forwarded-Proto") or "").split(",")[0]
    except Exception:
        proto = ""
    return proto.strip().lower() == "https"


def _session_cookie_value(headers, token, peer="127.0.0.1"):
    """Build the session Set-Cookie value. Adds `; Secure` whenever the
    request came in over HTTPS (_request_is_tls); plain-http logins (the
    escape hatch, owner-managed setups without TLS) keep working."""
    value = "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}".format(
        SESSION_COOKIE, token, SESSION_TTL)
    if _request_is_tls(headers, peer):
        value += "; Secure"
    return value


def _peer(handler):
    try:
        return handler.client_address[0]
    except Exception:
        return ""
SESSION_TTL = 12 * 3600
SESSION_IDLE_TIMEOUT = 120 * 60  # raised 2026-09-11: dashboard polls pause when tab hidden
PBKDF2_ITERATIONS = 200000
MIN_PASSWORD_LEN = 8
DEFAULT_ADMIN_USER = "admin"
DEFAULT_ADMIN_PASSWORD = "tuxwall"

_sessions = {}
_sessions_lock = threading.Lock()
_login_fails = {}


USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,32}$")
FULLNAME_RE = re.compile(r"^[^\x00-\x1f<>\"'/\\{}$]{0,64}$")


def _hash_password(password, salt_hex):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), PBKDF2_ITERATIONS
    ).hex()


def _migrate_legacy_record(data):
    """Convert single-user auth.json (pre-multi-user) to the users-list format."""
    if not (isinstance(data, dict) and data.get("salt") and data.get("hash") and data.get("username")):
        return False
    legacy = {
        "username": data["username"],
        "salt": data["salt"],
        "hash": data["hash"],
        "created": data.get("created", int(time.time())),
        "role": "admin",
        "owner": True,
    }
    if data.get("default_password"):
        legacy["default_password"] = True
    _save_users([legacy])
    return True


def _load_users():
    try:
        with open(AUTH_FILE, "r") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    if isinstance(data, dict) and isinstance(data.get("users"), list):
        return [u for u in data["users"] if isinstance(u, dict) and u.get("username") and u.get("hash")]
    if _migrate_legacy_record(data):
        return _load_users()
    return []


def _save_users(users):
    os.makedirs(os.path.dirname(AUTH_FILE), exist_ok=True)
    tmp = AUTH_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"users": users}, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, AUTH_FILE)


def _new_user(username, password, role, owner=False, is_default=False, fullname=""):
    record = {
        "username": username,
        "salt": secrets.token_bytes(32).hex(),
        "created": int(time.time()),
        "role": role,
        "owner": bool(owner),
        "fullname": fullname or "",
    }
    if is_default:
        record["default_password"] = True
    record["hash"] = _hash_password(password, record["salt"])
    return record


def _find_user(users, username):
    for u in users:
        if u["username"] == username:
            return u
    return None


def _ensure_default_auth():
    # Live patch 2026-09-06: default credentials removed. This is now a
    # no-op kept for its call sites. No users -> setup_required (fail
    # closed); the first admin is created via POST /api/auth/setup.
    # DEFAULT_ADMIN_PASSWORD is no longer used anywhere.
    return


def _create_session(username, role):
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _sessions_lock:
        for t in [t for t, s in list(_sessions.items())
                 if s["exp"] < now or now - s.get("last", now) > SESSION_IDLE_TIMEOUT]:
            del _sessions[t]
        _sessions[token] = {"exp": now + SESSION_TTL, "last": now,
                            "username": username, "role": role}
    return token


def _revoke_user_sessions(username):
    with _sessions_lock:
        for t in [t for t, s in _sessions.items() if s.get("username") == username]:
            del _sessions[t]


def _cookie_token(headers):
    raw = headers.get("Cookie") or ""
    for part in raw.split(";"):
        name, _, value = part.strip().partition("=")
        if name == SESSION_COOKIE:
            return value.strip()
    return None


def _session_identity(headers):
    """Return {username, role, owner} for a live session, else None.

    Re-checks the user list on every call so deleted users and changed
    roles take effect immediately without waiting for session expiry.
    """
    token = _cookie_token(headers)
    if not token:
        return None
    now = time.time()
    with _sessions_lock:
        sess = _sessions.get(token)
        if sess is None or sess["exp"] < now:
            _sessions.pop(token, None)
            return None
        if now - sess.get("last", now) > SESSION_IDLE_TIMEOUT:
            _sessions.pop(token, None)
            return None
        username = sess["username"]
        sess["last"] = now
        sess["exp"] = now + SESSION_TTL
    users = _load_users()
    user = _find_user(users, username)
    if user is None or user.get("disabled"):
        with _sessions_lock:
            _sessions.pop(token, None)
        return None
    return {
        "username": user["username"],
        "role": user.get("role", "viewer"),
        "owner": bool(user.get("owner")),
    }


def _valid_session(headers):
    return _session_identity(headers) is not None


def _is_admin(identity):
    return bool(identity) and identity.get("role") == "admin"


# Role gating (2026-09-12). Previously any authenticated session could call
# every state-changing endpoint; the read-only "viewer" role was enforced
# only by hiding controls in the browser, so a viewer could reboot the
# router, rewrite firewall rules, read WireGuard peer configs or drive the
# AI agent (which holds sudo). Both tables below are default-deny: a newly
# added endpoint is admin-only until it is deliberately listed here.

# POSTs a viewer may make. These are self-service account actions, and each
# one additionally verifies inside its handler that the caller is operating
# on their own account. Login/logout/setup are handled before the gate.
VIEWER_POST_PATHS = frozenset({
    "/api/auth/password",
    "/api/auth/totp/setup",
    "/api/auth/totp/confirm",
    "/api/auth/totp/disable",
})

# GETs that disclose credentials or grant shell reach, so admin-only.
# /api/backups/** ships raw archives containing auth.json and WireGuard
# private keys; /api/agent/** reaches the opencode agent; /api/logs/**
# returns raw service journals (client IPs/hostnames, auth failures, URLs,
# tokens printed by services - 3.3.3).
ADMIN_GET_PREFIXES = (
    "/api/logs",
    "/api/firewall/snapshots",
    "/api/backups",
    "/api/agent",
    "/api/alerts",
    "/api/plugins",
    "/api/system/kea-config",
    "/api/system/unbound-config",
    "/api/system/dhcp-form",
    "/api/system/unbound-form",
    "/api/community",
    "/api/crowdsec/allowlists",
    "/api/https",
    # AI security summary: each GET is a (possibly paid) LLM request; the
    # config view shows the API key's first/last 4 characters (3.3.6).
    "/api/security/ai-summary",
    "/api/security/ai-config",
    # Install canaries (3.7.x): the job's output tail names paths and the WAN address
    "/api/security/canary/install",
    # device monitoring: the local indicator list and the device alert
    # settings (3.3.7; device detail is admin-only in devices_get)
    "/api/devices/indicators",
    "/api/devices/alerts",
    "/api/devices/findings",
    "/api/devices/silence",
    # behaviour detection (3.3.8): shadow findings name devices and destinations
    "/api/devices/detectors",
    # Suricata rule suppression (3.3.7): names devices and their addresses
    "/api/security/suricata/suppress",
    # IPv6 take-over wizard (3.5.3): file contents, unit states, backups
    "/api/interfaces/ipv6-takeover",
    # Dynamic DNS (3.5.3): hostnames, the public addresses, masked tokens
    "/api/ddns",
)


def _drop_session(headers):
    token = _cookie_token(headers)
    if token:
        with _sessions_lock:
            _sessions.pop(token, None)


def _client_key(handler):
    # Only trust X-Real-IP when the connection itself came from the local
    # nginx proxy (loopback). Otherwise a LAN client could spoof the header
    # and rotate identities to bypass login rate limiting.
    try:
        direct = handler.client_address[0]
    except Exception:
        direct = ""
    if direct in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        real = handler.headers.get("X-Real-IP")
        if real and real.strip():
            return real.strip()
        fwd = handler.headers.get("X-Forwarded-For")
        if fwd and fwd.strip():
            return fwd.split(",")[0].strip()
        return direct
    return direct


# 2026-11-03 audit: loopback peer-IP trust was a hole - any local process
# (SSRF from the co-hosted public forum, malware) reached the loopback-exempt
# endpoints unauthenticated and could forge X-Real-IP to rotate login
# rate-limit buckets. Loopback exemptions now require a shared secret that
# lives in a root-only file, unreadable by other local users.
INTERNAL_TOKEN_FILE = "/etc/tuxwall/internal-token"
INTERNAL_TOKEN_HEADER = "X-Tuxwall-Token"


def _ensure_internal_token():
    """Root-only shared secret for loopback-exempt endpoints; created on
    first use. Returns "" when unavailable (exemptions then fail closed)."""
    try:
        with open(INTERNAL_TOKEN_FILE, "r") as f:
            return f.read().strip()
    except FileNotFoundError:
        tok = secrets.token_hex(32)
        try:
            with open(INTERNAL_TOKEN_FILE, "w") as f:
                f.write(tok)
            os.chmod(INTERNAL_TOKEN_FILE, 0o600)
            return tok
        except Exception:
            return ""
    except Exception:
        return ""


def _valid_internal_token(handler):
    tok = _ensure_internal_token()
    if not tok:
        return False
    supplied = handler.headers.get(INTERNAL_TOKEN_HEADER) or ""
    return hmac.compare_digest(supplied, tok)


def _is_trusted_local(handler):
    """Loopback peer AND the internal-token handshake. Only tuxwall's own
    units (which read the root-only token) qualify; a plain loopback
    connection - SSRF, local malware - does not."""
    try:
        direct = handler.client_address[0]
    except Exception:
        return False
    if direct not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return False
    return _valid_internal_token(handler)


# AI assistant (2026-11-14): read-only token for the opencode agent's tuxwall
# MCP tool (/usr/local/lib/tuxwall/tuxwall_mcp.py). The token file is
# readable by the tuxwall-agent group only. A request carrying the header is
# served ONLY when it is a direct loopback connection (no proxy headers -
# nginx always adds them, so the header is useless from the LAN), a GET, the
# token matches, and the path is in the explicit allowlist below. The
# resulting identity (role "agent-ro") never passes an admin/write check.
AGENT_API_TOKEN_DIR = "/etc/tuxwall/agent"
AGENT_API_TOKEN_FILE = AGENT_API_TOKEN_DIR + "/api.token"
AGENT_API_TOKEN_HEADER = "X-TuxWall-Agent-Token"
AGENT_API_GROUP = "tuxwall-agent"
AGENT_API_READ_PATHS = frozenset({
    "/api/status",
    "/api/system",
    "/api/system/services",
    "/api/firewall",
    "/api/firewall/managed",
    "/api/firewall/findings",
    "/api/firewall/suggestions",
    "/api/firewall/hits",
    "/api/firewall/interfaces",
    "/api/interfaces",
    "/api/interfaces/policy",
    "/api/leases",
    "/api/dns",
    "/api/crowdsec",
    "/api/crowdsec/summary",
    "/api/security",
    "/api/incidents",
    "/api/insights/history",
})
_AGENT_API_PROXY_HEADERS = ("X-Forwarded-For", "X-Real-IP", "X-Forwarded-Proto",
                            "X-Forwarded-Host", "Forwarded")


def _ensure_agent_api_token():
    """Create (or repair perms of) the agent read token. Called at start."""
    import grp
    try:
        gid = grp.getgrnam(AGENT_API_GROUP).gr_gid
    except KeyError:
        gid = 0   # no agent user yet: root-only until the next start
    try:
        os.makedirs(AGENT_API_TOKEN_DIR, mode=0o750, exist_ok=True)
        os.chown(AGENT_API_TOKEN_DIR, 0, gid)
        os.chmod(AGENT_API_TOKEN_DIR, 0o750)
        try:
            with open(AGENT_API_TOKEN_FILE) as f:
                ok = len(f.read().strip()) >= 32
        except FileNotFoundError:
            ok = False
        if not ok:
            fd, tmp = tempfile.mkstemp(prefix=".api.token.", dir=AGENT_API_TOKEN_DIR)
            try:
                os.fchmod(fd, 0o640)
                os.fchown(fd, 0, gid)
                with os.fdopen(fd, "w") as f:
                    f.write(secrets.token_urlsafe(32) + "\n")
                os.replace(tmp, AGENT_API_TOKEN_FILE)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        os.chown(AGENT_API_TOKEN_FILE, 0, gid)
        os.chmod(AGENT_API_TOKEN_FILE, 0o640)
    except Exception as exc:
        print("[agent-api] read token unavailable: %s" % type(exc).__name__, flush=True)


def _agent_api_token():
    try:
        with open(AGENT_API_TOKEN_FILE) as f:
            tok = f.read().strip()
    except OSError:
        return ""
    return tok if len(tok) >= 32 else ""


def _agent_ro_identity(handler, path):
    """Validate a request that carries the agent token header (GET only).
    Returns the read-only identity, or None after sending the error."""
    try:
        direct = handler.client_address[0]
    except Exception:
        direct = ""
    if (direct not in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
            or any(handler.headers.get(h) is not None for h in _AGENT_API_PROXY_HEADERS)):
        handler._send(403, {"ok": False, "error": "Agent token accepted from local direct connections only"})
        return None
    tok = _agent_api_token()
    supplied = handler.headers.get(AGENT_API_TOKEN_HEADER) or ""
    if not tok or not hmac.compare_digest(supplied.encode(), tok.encode()):
        handler._send(401, {"ok": False, "error": "Invalid agent token"})
        return None
    if path not in AGENT_API_READ_PATHS:
        handler._send(403, {"ok": False, "error": "Endpoint not available to the agent read token"})
        return None
    return {"username": "agent", "role": "agent-ro", "owner": False}


# --- opencode agent (AI providers/keys/models config, the agent proxy Handler methods, tripwire recovery via the agent): www/includes/agent_proxy.py 
import agent_proxy as _agp  # noqa: E402
_agp.bind(_Globals(globals()))


# opencode agent (agent_proxy.py): the key dir stays here (AGENT_API_TOKEN_DIR at import time)
AGENT_KEYS_DIR = AGENT_API_TOKEN_DIR + "/keys"


# 2026-11-03 audit: global failure cap. The per-source lockout was
# bypassable by rotating the source key - a DIRECT loopback connection
# (SSRF from the co-hosted public service, local malware) controls
# X-Real-IP, which _client_key honors for loopback peers, so every attempt
# got a fresh bucket. A global windowed cap makes rotation useless. Normal
# households never come near LOGIN_GLOBAL_MAX.
_LOGIN_FAIL_GLOBAL = []
LOGIN_GLOBAL_WINDOW = 600   # seconds
LOGIN_GLOBAL_MAX = 40       # failures across all sources within the window


def _login_lock_remaining(ip):
    now = time.time()
    while _LOGIN_FAIL_GLOBAL and now - _LOGIN_FAIL_GLOBAL[0] >= LOGIN_GLOBAL_WINDOW:
        _LOGIN_FAIL_GLOBAL.pop(0)
    if len(_LOGIN_FAIL_GLOBAL) >= LOGIN_GLOBAL_MAX:
        return int(_LOGIN_FAIL_GLOBAL[0] + LOGIN_GLOBAL_WINDOW - now) + 1
    entry = _login_fails.get(ip)
    if not entry:
        return 0
    _, locked_until = entry
    if locked_until <= now:
        return 0
    return int(locked_until - now) + 1


def _record_login_failure(ip):
    _LOGIN_FAIL_GLOBAL.append(time.time())
    count, _ = _login_fails.get(ip, (0, 0.0))
    count += 1
    lockout = min(30 * (2 ** max(0, count - 5)), 900) if count >= 5 else 0
    _login_fails[ip] = (count, time.time() + lockout)


def _clear_login_failures(ip):
    _login_fails.pop(ip, None)


# ---- TOTP two-factor authentication ----
TOTP_STEP = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1


def _totp_code(secret_b32, step):
    """RFC 6238 code (SHA-1, 6 digits) for a given 30s timestep."""
    key = base64.b32decode(secret_b32, casefold=True)
    digest = hmac.new(key, step.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0xF
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return str(value % (10 ** TOTP_DIGITS)).zfill(TOTP_DIGITS)


def _totp_match(secret_b32, code, last_step=None):
    """Return the timestep matching a valid 6-digit code, else None.

    Accepts the previous/current/next step (authenticator clock skew) but
    never a step at or before `last_step`, so a used code cannot be replayed.
    """
    if not secret_b32 or not re.fullmatch(r"\d{6}", str(code or "")):
        return None
    now_step = int(time.time()) // TOTP_STEP
    for step in (now_step, now_step - TOTP_WINDOW, now_step + TOTP_WINDOW):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(_totp_code(secret_b32, step), code):
            return step
    return None


def _totp_uri(username, secret_b32):
    label = urllib.parse.quote("TuxWall:" + username)
    return "otpauth://totp/{}?secret={}&issuer=TuxWall&algorithm=SHA1&digits={}&period={}".format(
        label, secret_b32, TOTP_DIGITS, TOTP_STEP
    )


def validate_password_strength(password):
    password = str(password or "")
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError("Password must be at least {} characters".format(MIN_PASSWORD_LEN))
    if len(password) > 256:
        raise ValueError("Password too long")
    return password


def _can_manage_users(users, me):
    if me is None or me.get("disabled"):
        return False
    if me.get("owner"):
        return True
    if me.get("role") != "admin":
        return False
    return not any(u.get("owner") and not u.get("disabled") for u in users)


def auth_session_state(identity=None):
    _ensure_default_auth()
    users = _load_users()
    me = _find_user(users, identity["username"]) if identity else None
    state = {
        "ok": True,
        "authenticated": me is not None,
        "username": me["username"] if me else "",
        "role": (me.get("role", "viewer") if me else ""),
        "is_owner": bool(me and me.get("owner")),
        "can_manage_users": _can_manage_users(users, me),
        "setup_required": not users,
        "default_password": bool(me and me.get("default_password")),
        "totp_enabled": bool(me and me.get("totp_secret")),
    }
    active = load_ui_conf().get("active_theme", "dark")
    theme = None
    for t in list_themes()["themes"]:
        if t["id"] == active:
            theme = {"id": t["id"], "name": t["name"], "dark": t["dark"], "colors": t["colors"]}
            if t.get("style"):
                theme["style"] = t["style"]
            break
    state["active_theme"] = theme or {
        "id": "dark", "name": "Dark", "dark": True,
        "colors": {k: v for k, v in BUILTIN_THEMES[0]["colors"].items()},
    }
    # The router's location only for signed-in users (attack map, settings):
    # this endpoint answers unauthenticated callers too (login page).
    if me is not None:
        _uc = load_ui_conf()
        state["router_lat"] = _uc.get("router_lat")
        state["router_lon"] = _uc.get("router_lon")
    return state


def attempt_login(body, ip):
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")

    _ensure_default_auth()

    remaining = _login_lock_remaining(ip)
    if remaining > 0:
        raise PermissionError("Too many failed attempts. Try again in {}s".format(remaining))

    users = _load_users()
    user = _find_user(users, username)
    if user is None or not hmac.compare_digest(
        _hash_password(password, user["salt"]), user["hash"]
    ):
        _record_login_failure(ip)
        remaining = _login_lock_remaining(ip)
        hint = " Invalid credentials."
        if remaining:
            hint += " Locked for {}s.".format(remaining)
        raise PermissionError(hint.strip())
    if user.get("disabled"):
        raise PermissionError("This account is disabled")

    secret = user.get("totp_secret")
    if secret:
        matched = _totp_match(secret, body.get("totp_code"), user.get("totp_last_step"))
        if matched is None:
            if not str(body.get("totp_code") or "").strip():
                # Password is correct: ask the client for the second factor.
                return {"ok": True, "totp_required": True}
            _record_login_failure(ip)
            remaining = _login_lock_remaining(ip)
            hint = " Invalid verification code."
            if remaining:
                hint += " Locked for {}s.".format(remaining)
            raise PermissionError(hint.strip())
        user["totp_last_step"] = matched
        try:
            _save_users(users)  # persist replay guard
        except OSError:
            pass  # best-effort; do not block login on a failed write

    _clear_login_failures(ip)
    return {
        "ok": True,
        "username": user["username"],
        "role": user.get("role", "viewer"),
        "is_owner": bool(user.get("owner")),
        "can_manage_users": _can_manage_users(_load_users(), user),
        "default_password": bool(user.get("default_password")),
        "totp_enabled": bool(user.get("totp_secret")),
    }


def setup_first_admin(body, ip):
    """Create the initial owner-admin when no users exist yet.

    Fail-closed: refuses (and counts against login rate limiting) when
    any user already exists. Returns a login-style result dict."""
    remaining = _login_lock_remaining(ip)
    if remaining > 0:
        raise PermissionError(
            "Too many failed attempts. Try again in {}s".format(remaining))
    if _load_users():
        _record_login_failure(ip)
        raise PermissionError("Setup already completed")
    username = str(body.get("username") or "").strip()
    if not USERNAME_RE.match(username):
        raise ValueError(
            "Invalid username (1-32 chars: letters, digits, _ . -)")
    password = validate_password_strength(body.get("password"))
    if _load_users():
        raise PermissionError("Setup already completed")
    user = _new_user(username, password, "admin", owner=True)
    _save_users([user])
    _clear_login_failures(ip)
    return {
        "ok": True,
        "username": user["username"],
        "role": "admin",
        "is_owner": True,
        "can_manage_users": True,
        "default_password": False,
        "totp_enabled": False,
    }


def change_password(body, identity):
    if not identity:
        raise PermissionError("Authentication required")
    users = _load_users()
    user = _find_user(users, identity["username"])
    if user is None:
        raise PermissionError("Account no longer exists")
    current = str(body.get("current") or "")
    new = validate_password_strength(body.get("new"))
    if not hmac.compare_digest(_hash_password(current, user["salt"]), user["hash"]):
        raise PermissionError("Current password is incorrect")
    user["salt"] = secrets.token_bytes(32).hex()
    user["hash"] = _hash_password(new, user["salt"])
    user.pop("default_password", None)
    _save_users(users)
    return {"ok": True}


def totp_setup(identity):
    """Start enrollment: store a pending secret, return it with an otpauth URI."""
    if not identity:
        raise PermissionError("Authentication required")
    users = _load_users()
    user = _find_user(users, identity["username"])
    if user is None:
        raise PermissionError("Account no longer exists")
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    user["totp_pending_secret"] = secret
    try:
        _save_users(users)
    except OSError as exc:
        raise PermissionError("Could not write auth config: %s" % exc.strerror)
    return {"ok": True, "secret": secret, "uri": _totp_uri(user["username"], secret)}


def totp_confirm(body, identity):
    """Finish enrollment: verify a code against the pending secret and activate."""
    if not identity:
        raise PermissionError("Authentication required")
    users = _load_users()
    user = _find_user(users, identity["username"])
    if user is None:
        raise PermissionError("Account no longer exists")
    pending = user.get("totp_pending_secret")
    if not pending:
        raise PermissionError("No enrollment in progress - start setup again")
    matched = _totp_match(pending, body.get("code"))
    if matched is None:
        raise PermissionError("Invalid verification code")
    user["totp_secret"] = user.pop("totp_pending_secret")
    user["totp_last_step"] = matched
    try:
        _save_users(users)
    except OSError as exc:
        raise PermissionError("Could not save the 2FA secret: %s" % exc.strerror)
    return {"ok": True, "totp_enabled": True}


def totp_disable(body, identity):
    """Turn off 2FA: requires the current password, plus a code if enrolled."""
    if not identity:
        raise PermissionError("Authentication required")
    users = _load_users()
    user = _find_user(users, identity["username"])
    if user is None:
        raise PermissionError("Account no longer exists")
    current = str(body.get("current") or "")
    if not hmac.compare_digest(_hash_password(current, user["salt"]), user["hash"]):
        raise PermissionError("Current password is incorrect")
    if user.get("totp_secret") and \
            _totp_match(user["totp_secret"], body.get("code"), user.get("totp_last_step")) is None:
        raise PermissionError("Invalid verification code")
    user.pop("totp_secret", None)
    user.pop("totp_pending_secret", None)
    user.pop("totp_last_step", None)
    try:
        _save_users(users)
    except OSError as exc:
        raise PermissionError("Could not save: %s" % exc.strerror)
    return {"ok": True, "totp_enabled": False}


def _require_owner(identity):
    if not identity:
        raise PermissionError("Authentication required")
    users = _load_users()
    me = _find_user(users, identity["username"])
    if me is None:
        raise PermissionError("Account no longer exists")
    if not me.get("owner"):
        # Fail-open only when the primary admin is disabled or gone:
        # then any enabled admin can manage users (e.g. re-enable the owner).
        owner_active = any(u.get("owner") and not u.get("disabled") for u in users)
        if owner_active or me.get("role") != "admin":
            raise PermissionError("Only the primary administrator can manage users")
    return users


def list_users(identity):
    users = _require_owner(identity)
    return {
        "ok": True,
        "users": [
            {
                "username": u["username"],
                "role": u.get("role", "viewer"),
                "owner": bool(u.get("owner")),
                "disabled": bool(u.get("disabled")),
                "fullname": u.get("fullname", ""),
                "created": u.get("created"),
                "totp": bool(u.get("totp_secret")),
            }
            for u in users
        ],
    }


def _validate_fullname(fullname):
    fullname = str(fullname or "").strip()
    if not FULLNAME_RE.match(fullname):
        raise ValueError("Full name must be 0-64 characters (no angle brackets or quotes)")
    return fullname


def add_user(body, identity):
    users = _require_owner(identity)
    username = str(body.get("username") or "").strip()
    if not USERNAME_RE.match(username):
        raise ValueError("Username must be 1-32 characters: letters, digits, dot, dash, underscore")
    if _find_user(users, username):
        raise ValueError("That username already exists")
    password = validate_password_strength(body.get("password"))
    fullname = _validate_fullname(body.get("fullname"))
    role = body.get("role") or "viewer"
    if role not in ("admin", "viewer"):
        raise ValueError("Role must be admin or viewer")
    users.append(_new_user(username, password, role, fullname=fullname))
    if body.get("enabled") is False:
        users[-1]["disabled"] = True
    _save_users(users)
    return {"ok": True}


def update_user(body, identity):
    users = _require_owner(identity)
    username = str(body.get("username") or "")
    user = _find_user(users, username)
    if user is None:
        raise ValueError("No such user")
    changed = {}
    if "fullname" in body:
        user["fullname"] = changed["fullname"] = _validate_fullname(body.get("fullname"))
    if "password" in body and str(body.get("password") or ""):
        new = validate_password_strength(body.get("password"))
        user["salt"] = secrets.token_bytes(32).hex()
        user["hash"] = _hash_password(new, user["salt"])
        user.pop("default_password", None)
        changed["password"] = True
    if "role" in body:
        role = body.get("role")
        if role not in ("admin", "viewer"):
            raise ValueError("Role must be admin or viewer")
        if user.get("owner") and role != "admin":
            raise PermissionError("The primary administrator must keep the admin role")
        user["role"] = changed["role"] = role
    if "enabled" in body:
        enabled = bool(body.get("enabled"))
        if not enabled:
            _check_disable_allowed(users, user)
            user["disabled"] = True
        else:
            user.pop("disabled", None)
        changed["enabled"] = enabled
    if not changed:
        raise ValueError("Nothing to update")
    _save_users(users)
    if user.get("disabled"):
        _revoke_user_sessions(username)
    changed["ok"] = True
    changed["username"] = username
    return changed


def delete_user(body, identity):
    users = _require_owner(identity)
    username = str(body.get("username") or "")
    user = _find_user(users, username)
    if user is None:
        raise ValueError("No such user")
    if user.get("owner"):
        raise PermissionError("The primary administrator account cannot be removed")
    users.remove(user)
    _save_users(users)
    _revoke_user_sessions(username)
    return {"ok": True}


def _other_enabled_admins(users, username):
    return [
        u for u in users
        if u["username"] != username and not u.get("disabled") and u.get("role") == "admin"
    ]


def _check_disable_allowed(users, user):
    """Prevent disabling the last enabled administrator (would lock everyone out)."""
    if not user.get("disabled") and (user.get("owner") or user.get("role") == "admin"):
        if not _other_enabled_admins(users, user["username"]):
            raise PermissionError(
                "At least one other enabled admin account must exist before disabling this one"
            )


def set_user_enabled(body, identity):
    users = _require_owner(identity)
    username = str(body.get("username") or "")
    user = _find_user(users, username)
    if user is None:
        raise ValueError("No such user")
    enabled = bool(body.get("enabled"))
    if not enabled:
        _check_disable_allowed(users, user)
        user["disabled"] = True
    else:
        user.pop("disabled", None)
    _save_users(users)
    if not enabled:
        _revoke_user_sessions(username)
    return {"ok": True, "username": username, "enabled": enabled}


def reset_user_password(body, identity):
    users = _require_owner(identity)
    username = str(body.get("username") or "")
    user = _find_user(users, username)
    if user is None:
        raise ValueError("No such user")
    new = validate_password_strength(body.get("password"))
    user["salt"] = secrets.token_bytes(32).hex()
    user["hash"] = _hash_password(new, user["salt"])
    user.pop("default_password", None)
    _save_users(users)
    _revoke_user_sessions(username)
    return {"ok": True}

THEME_COLOR_KEYS = ("bg", "bg-elev", "card", "border", "text", "muted", "accent", "green", "red", "amber")
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
THEME_NAME_RE = re.compile(r"^[^<>\"'/\\{}$]{1,40}$")

BUILTIN_THEMES = [
    {
        "id": "dark", "name": "Dark", "builtin": True, "dark": True,
        "colors": {
            "bg": "#0f1419", "bg-elev": "#161b22", "card": "#1c2333",
            "border": "#2d333b", "text": "#e6edf3", "muted": "#8b949e",
            "accent": "#4f8cff", "green": "#3fb950", "red": "#f85149",
            "amber": "#d29922",
        },
    },
    {
        "id": "light", "name": "Light", "builtin": True, "dark": False,
        "colors": {
            "bg": "#f6f8fa", "bg-elev": "#ffffff", "card": "#ffffff",
            "border": "#d0d7de", "text": "#1f2328", "muted": "#59636e",
            "accent": "#0969da", "green": "#1a7f37", "red": "#cf222e",
            "amber": "#9a6700",
        },
    },
    {
        "id": "nord", "name": "Nord", "builtin": True, "dark": True,
        "colors": {
            "bg": "#2e3440", "bg-elev": "#3b4252", "card": "#3b4252",
            "border": "#4c566a", "text": "#eceff4", "muted": "#a7b1c2",
            "accent": "#88c0d0", "green": "#a3be8c", "red": "#bf616a",
            "amber": "#ebcb8b",
        },
    },
    {
        "id": "dracula", "name": "Dracula", "builtin": True, "dark": True,
        "colors": {
            "bg": "#282a36", "bg-elev": "#21222c", "card": "#2f3141",
            "border": "#44475a", "text": "#f8f8f2", "muted": "#a4a8bc",
            "accent": "#bd93f9", "green": "#50fa7b", "red": "#ff5555",
            "amber": "#ffb86c",
        },
    },
    {
        "id": "gruvbox", "name": "Gruvbox Dark", "builtin": True, "dark": True,
        "colors": {
            "bg": "#282828", "bg-elev": "#1d2021", "card": "#32302f",
            "border": "#504945", "text": "#ebdbb2", "muted": "#a89984",
            "accent": "#fe8019", "green": "#b8bb26", "red": "#fb4934",
            "amber": "#fabd2f",
        },
    },
    {
        "id": "solarized-light", "name": "Solarized Light", "builtin": True, "dark": False,
        "colors": {
            "bg": "#eee8d5", "bg-elev": "#fdf6e3", "card": "#fdf6e3",
            "border": "#dcd4ba", "text": "#073642", "muted": "#657b83",
            "accent": "#268bd2", "green": "#859900", "red": "#dc322f",
            "amber": "#b58900",
        },
    },
    {
        "id": "tokyo-night", "name": "Tokyo Night", "builtin": True, "dark": True,
        "colors": {
            "bg": "#1a1b2e", "bg-elev": "#16213e", "card": "#1f2b47",
            "border": "#2a3a5c", "text": "#c0caf5", "muted": "#565f89",
            "accent": "#7aa2f7", "green": "#9ece6a", "red": "#f7768e",
            "amber": "#e0af68",
        },
    },
    {
        "id": "catppuccin", "name": "Catppuccin Mocha", "builtin": True, "dark": True,
        "colors": {
            "bg": "#1e1e2e", "bg-elev": "#181825", "card": "#313244",
            "border": "#45475a", "text": "#cdd6f4", "muted": "#6c7086",
            "accent": "#89b4fa", "green": "#a6e3a1", "red": "#f38ba8",
            "amber": "#fab387",
        },
    },
    {
        "id": "cyberpunk", "name": "Cyberpunk", "builtin": True, "dark": True,
        "colors": {
            "bg": "#0d0d1a", "bg-elev": "#12122b", "card": "#1a1a3e",
            "border": "#2a2a60", "text": "#e8e8ff", "muted": "#7a7aaa",
            "accent": "#00f5ff", "green": "#39ff14", "red": "#ff0055",
            "amber": "#ffcc00",
        },
    },
    {
        "id": "emerald", "name": "Emerald Dark", "builtin": True, "dark": True,
        "colors": {
            "bg": "#0d1a14", "bg-elev": "#121f19", "card": "#1a2e22",
            "border": "#274031", "text": "#d4f0dc", "muted": "#6a9e7a",
            "accent": "#34d475", "green": "#22c55e", "red": "#f56565",
            "amber": "#f6ad55",
        },
    },
    {
        "id": "rose-pine", "name": "Rosé Pine", "builtin": True, "dark": True,
        "colors": {
            "bg": "#191724", "bg-elev": "#1f1d2e", "card": "#26233a",
            "border": "#393552", "text": "#e0def4", "muted": "#6e6a86",
            "accent": "#c4a7e7", "green": "#9ccfd8", "red": "#eb6f92",
            "amber": "#f6c177",
        },
    },
    {
        "id": "midnight", "name": "Midnight Glass", "builtin": True, "dark": True,
        "colors": {
            "bg": "#080c14", "bg-elev": "#0e1521", "card": "#111c2e",
            "border": "#1e2d47", "text": "#dce8f8", "muted": "#5a7499",
            "accent": "#60a5fa", "green": "#34d399", "red": "#f87171",
            "amber": "#fbbf24",
        },
    },
]


def load_ui_conf():
    try:
        with open(UI_CONF_FILE, "r") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_ui_conf(data):
    os.makedirs(os.path.dirname(UI_CONF_FILE), exist_ok=True)
    tmp = UI_CONF_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, UI_CONF_FILE)


def _custom_theme_files():
    try:
        names = os.listdir(THEMES_DIR)
    except OSError:
        return []
    out = []
    for name in names:
        if not name.endswith(".json"):
            continue
        base = name[:-5]
        if not re.match(r"^[a-z0-9][a-z0-9-]{0,47}$", base):
            continue
        try:
            with open(os.path.join(THEMES_DIR, name), "r") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        colors = data.get("colors")
        if not isinstance(colors, dict):
            continue
        entry = {
            "id": base,
            "name": str(data.get("name") or base)[:40],
            "builtin": False,
            "dark": bool(data.get("dark", True)),
            "colors": {k: str(colors.get(k, "")) for k in THEME_COLOR_KEYS},
        }
        style = _clean_theme_style(data.get("style"))
        if style:
            entry["style"] = style
        out.append(entry)
    out.sort(key=lambda t: t["name"].lower())
    return out


def _find_builtin_theme(theme_id):
    for t in BUILTIN_THEMES:
        if t["id"] == theme_id:
            return dict(t)
    return None


def list_themes():
    themes = [_find_builtin_theme(t["id"]) for t in BUILTIN_THEMES]
    themes += _custom_theme_files()
    active = load_ui_conf().get("active_theme", "dark")
    if active != "dark" and not any(t["id"] == active for t in themes):
        active = "dark"
    return {"ok": True, "active": active, "themes": themes}


def _clean_theme_style(value):
    """Optional 'style' key of a custom theme: the id of a built-in theme
    whose look (surfaces, corners, fonts, effects) it inherits."""
    style = str(value or "").strip().lower()
    if style and any(t["id"] == style for t in BUILTIN_THEMES):
        return style
    return ""


def validate_theme_payload(body):
    name = str(body.get("name") or "").strip()
    if not name:
        raise ValueError("Theme name is required")
    if not THEME_NAME_RE.match(name):
        raise ValueError("Theme name contains invalid characters")
    colors = body.get("colors")
    if not isinstance(colors, dict):
        raise ValueError("colors object is required")
    clean = {}
    for key in THEME_COLOR_KEYS:
        val = str(colors.get(key) or "").strip()
        if not HEX_COLOR_RE.match(val):
            raise ValueError("Invalid or missing color '{}' (use #rrggbb)".format(key))
        clean[key] = val.lower()
    dark = bool(body.get("dark", True))
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:32] or "custom"
    return {"name": name, "dark": dark, "colors": clean, "slug": slug,
            "style": _clean_theme_style(body.get("style"))}


def save_custom_theme(payload):
    if _find_builtin_theme(payload["slug"]):
        raise FileExistsError("'{}' is a built-in theme name".format(payload["name"]))
    os.makedirs(THEMES_DIR, exist_ok=True)
    path = os.path.join(THEMES_DIR, payload["slug"] + ".json")
    if os.path.exists(path):
        raise FileExistsError("A theme named '{}' already exists".format(payload["name"]))
    record = {"name": payload["name"], "dark": payload["dark"], "colors": payload["colors"]}
    if payload.get("style"):
        record["style"] = payload["style"]
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(record, f, indent=2)
    os.replace(tmp, path)
    return {
        "id": payload["slug"],
        "name": payload["name"],
        "builtin": False,
        "dark": payload["dark"],
        "colors": payload["colors"],
        **({"style": payload["style"]} if payload.get("style") else {}),
    }


def delete_custom_theme(theme_id):
    base = str(theme_id or "")
    if not re.match(r"^[a-z0-9][a-z0-9-]{0,47}$", base):
        raise ValueError("Invalid theme id")
    path = os.path.join(THEMES_DIR, base + ".json")
    if not os.path.isfile(path):
        raise ValueError("Custom theme not found")
    os.remove(path)
    conf = load_ui_conf()
    if conf.get("active_theme") == base:
        conf["active_theme"] = "dark"
        save_ui_conf(conf)
    return {"ok": True, "deleted": base}


def set_active_theme(theme_id):
    theme_id = str(theme_id or "")
    known = _find_builtin_theme(theme_id) is not None
    if not known:
        known = os.path.isfile(os.path.join(THEMES_DIR, theme_id + ".json"))
    if not known:
        raise ValueError("Unknown theme '{}'".format(theme_id))
    conf = load_ui_conf()
    conf["active_theme"] = theme_id
    save_ui_conf(conf)
    return {"ok": True, "active": theme_id}


def set_router_location(lat, lon):
    """Persist the router (home/target) location used by the attack map."""
    try:
        lat = float(lat)
        lon = float(lon)
    except (TypeError, ValueError):
        raise ValueError("Latitude and longitude must be numbers.")
    if not -90.0 <= lat <= 90.0:
        raise ValueError("Latitude must be between -90 and 90.")
    if not -180.0 <= lon <= 180.0:
        raise ValueError("Longitude must be between -180 and 180.")
    conf = load_ui_conf()
    conf["router_lat"] = lat
    conf["router_lon"] = lon
    save_ui_conf(conf)
    return {"ok": True, "lat": lat, "lon": lon}


BASELINES_FILE = "/etc/tuxwall/baselines.json"

def load_baselines():
    try:
        with open(BASELINES_FILE, "r") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def save_baselines(data):
    allowed_keys = {"retransBaseline", "cakeDropsBaseline", "cakeOverlimitsBaseline"}
    filtered = {k: int(v) for k, v in data.items() if k in allowed_keys}
    with open(BASELINES_FILE, "w") as f:
        json.dump(filtered, f, indent=2)


def _dpkg_version(pkg):
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Version}", pkg],
            capture_output=True, text=True, timeout=5,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except Exception:
        pass
    return ""


_FASTFETCH_CACHE = {"ts": 0, "output": "", "html": ""}

FASTFETCH_BIN = shutil.which("fastfetch") or "/usr/bin/fastfetch"

_FF_SGR_RE = re.compile(r"\x1b\[([0-9;]*)m")
_FF_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# xterm palette for standard / bright foreground/background colors.
_FF_STD = {
    30: "#000000", 31: "#cd0000", 32: "#00cd00", 33: "#cdcd00",
    34: "#0000ee", 35: "#cd00cd", 36: "#00cdcd", 37: "#e5e5e5",
    90: "#7f7f7f", 91: "#ff0000", 92: "#00ff00", 93: "#ffff00",
    94: "#5c5cff", 95: "#ff00ff", 96: "#00ffff", 97: "#ffffff",
}


def _ff_256_color(n):
    """Map a 256-color palette index to a hex color."""
    n = n % 256
    if n < 8:
        return _FF_STD[30 + n]
    if n < 16:
        return _FF_STD[90 + (n - 8)]
    if 16 <= n <= 231:
        n -= 16
        r = (n // 36) % 6
        g = (n // 6) % 6
        b = n % 6
        conv = lambda v: 0 if v == 0 else 55 + v * 40
        return "#%02x%02x%02x" % (conv(r), conv(g), conv(b))
    v = 8 + (n - 232) * 10
    return "#%02x%02x%02x" % (v, v, v)


def _ff_html_escape(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def ansi_to_html(text):
    """Convert terminal output with SGR color escapes to styled HTML.

    Only <span style="..."> tags are emitted; all text is HTML-escaped.
    Non-SGR escape sequences (cursor movement etc.) are stripped.
    """
    out = []
    fg = None
    bg = None
    bold = False
    open_span = False

    def close():
        nonlocal open_span
        if open_span:
            out.append("</span>")
            open_span = False

    def reopen():
        nonlocal open_span
        styles = []
        if fg:
            styles.append("color:" + fg)
        if bg:
            styles.append("background:" + bg)
        if bold:
            styles.append("font-weight:bold")
        if styles:
            out.append('<span style="' + ";".join(styles) + '">')
            open_span = True

    pos = 0
    for m in _FF_SGR_RE.finditer(text):
        if m.start() > pos:
            chunk = _FF_CSI_RE.sub("", text[pos:m.start()])
            out.append(_ff_html_escape(chunk))
        params = m.group(1)
        codes = [int(c) if c else 0 for c in params.split(";")] if params else [0]
        close()
        i = 0
        while i < len(codes):
            c = codes[i]
            if c == 0:
                fg, bg, bold = None, None, False
            elif c == 1:
                bold = True
            elif c == 22:
                bold = False
            elif c in _FF_STD and c < 50:
                fg = _FF_STD[c]
            elif 90 <= c <= 97:
                fg = _FF_STD[c]
            elif c == 39:
                fg = None
            elif 40 <= c <= 47:
                bg = _FF_STD.get(c - 10)
            elif 100 <= c <= 107:
                bg = _FF_STD.get(c - 10)
            elif c == 49:
                bg = None
            elif c in (38, 48):
                is_fg = c == 38
                if i + 1 < len(codes) and codes[i + 1] == 5 and i + 2 < len(codes):
                    col = _ff_256_color(codes[i + 2])
                    if is_fg:
                        fg = col
                    else:
                        bg = col
                    i += 2
                elif (i + 1 < len(codes) and codes[i + 1] == 2
                        and i + 4 < len(codes)):
                    col = "#%02x%02x%02x" % (
                        codes[i + 2] % 256, codes[i + 3] % 256, codes[i + 4] % 256)
                    if is_fg:
                        fg = col
                    else:
                        bg = col
                    i += 4
            i += 1
        reopen()
        pos = m.end()
    if pos < len(text):
        out.append(_ff_html_escape(_FF_CSI_RE.sub("", text[pos:])))
    close()
    return "".join(out)


def build_fastfetch():
    """Run fastfetch (distro logo on top, colors forced) and return its output.

    Returns both plain text ("output") and an ANSI-to-HTML conversion
    ("html") so the dashboard can render the logo in color like a terminal.
    Cached for a few seconds so the System page can poll without spawning
    a process on every request.
    """
    now = time.time()
    if _FASTFETCH_CACHE["output"] and now - _FASTFETCH_CACHE["ts"] < 10:
        return {"ok": True, "output": _FASTFETCH_CACHE["output"],
                "logo": _FASTFETCH_CACHE.get("logo", ""),
                "info": _FASTFETCH_CACHE.get("info", ""),
                "html": _FASTFETCH_CACHE["html"],
                "html_logo": _FASTFETCH_CACHE.get("html_logo", ""),
                "html_info": _FASTFETCH_CACHE.get("html_info", ""),
                "cached": True}
    if not FASTFETCH_BIN or not os.path.isfile(FASTFETCH_BIN):
        return {"ok": False, "error": "fastfetch is not installed"}
    try:
        proc = subprocess.run(
            [FASTFETCH_BIN, "--pipe", "false", "--logo-position", "top",
             "--separator", ": ", "-s",
             "Title:Separator:OS:Host:Kernel:Uptime:Packages:Shell:CPU:Memory:Swap:Disk:LocalIP:Locale"],
            capture_output=True, text=True, timeout=10,
        )
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if proc.returncode != 0:
        return {"ok": False, "error": (proc.stderr or "fastfetch failed").strip()}
    raw = proc.stdout or ""
    # Split logo (everything before the first blank line) from the spec
    # block so the dashboard can lay them out side by side.
    logo_raw, info_raw = [], []
    seen_blank = False
    for line in raw.splitlines():
        if not _FF_CSI_RE.sub("", line).strip():
            seen_blank = True
            continue
        (info_raw if seen_blank else logo_raw).append(line.rstrip())
    # Plain-text variant: strip all escapes, drop the trailing color-palette
    # blocks (lines of only block characters).
    def _plain(lines):
        out = []
        for line in lines:
            s = _FF_CSI_RE.sub("", line).rstrip()
            if not s.strip():
                continue
            if re.fullmatch(r"[█▓▒░ ]+", s.strip()):
                continue
            out.append(s)
        return "\n".join(out).strip()

    # Colored variant: same filtering, then ANSI -> HTML per line so a
    # stray span can never leak across a dropped line.
    def _colored(lines):
        out = []
        for line in lines:
            if not _FF_CSI_RE.sub("", line).strip():
                continue
            if re.fullmatch(r"[█▓▒░ ]+",
                             _FF_CSI_RE.sub("", line).strip()):
                continue
            out.append(ansi_to_html(line.rstrip()))
        return "\n".join(out).strip()

    logo = _plain(logo_raw)
    info = _plain(info_raw)
    output = (logo + "\n\n" + info).strip()
    if not output:
        return {"ok": False, "error": "fastfetch produced no output"}
    html_logo = _colored(logo_raw)
    html_info = _colored(info_raw)
    _FASTFETCH_CACHE["ts"] = now
    _FASTFETCH_CACHE["output"] = output
    _FASTFETCH_CACHE["logo"] = logo
    _FASTFETCH_CACHE["info"] = info
    _FASTFETCH_CACHE["html"] = (html_logo + "\n\n" + html_info).strip()
    _FASTFETCH_CACHE["html_logo"] = html_logo
    _FASTFETCH_CACHE["html_info"] = html_info
    return {"ok": True, "output": output, "logo": logo, "info": info,
            "html": _FASTFETCH_CACHE["html"],
            "html_logo": html_logo, "html_info": html_info,
            "cached": False}


def build_system():
    def read(path, default=""):
        try:
            with open(path, "r") as f:
                return f.read().strip()
        except OSError:
            return default

    os_info = {}
    for line in read("/etc/os-release").splitlines():
        key, _, value = line.partition("=")
        if key:
            os_info[key] = value.strip('"')

    uname = os.uname()

    uptime = 0.0
    try:
        uptime = float(read("/proc/uptime").split()[0])
    except (ValueError, IndexError):
        pass

    cpu_model = ""
    cpu_cores = 0
    for line in read("/proc/cpuinfo").splitlines():
        if line.startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip()
        elif line.startswith("processor"):
            cpu_cores += 1

    mem = {"total": 0, "available": 0, "used": 0}
    swap = {"total": 0, "free": 0, "used": 0}
    for line in read("/proc/meminfo").splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "MemTotal:":
            mem["total"] = int(parts[1]) * 1024
        elif parts[0] == "MemAvailable:":
            mem["available"] = int(parts[1]) * 1024
        elif parts[0] == "SwapTotal:":
            swap["total"] = int(parts[1]) * 1024
        elif parts[0] == "SwapFree:":
            swap["free"] = int(parts[1]) * 1024
        elif parts[0] in ("MemFree:", "Buffers:", "Cached:", "SReclaimable:", "Shmem:"):
            mem[parts[0][:-1].lower()] = int(parts[1]) * 1024
    mem["used"] = mem["total"] - mem["available"]
    # Breakdown for the Overview: page cache (incl. reclaimable slab, minus
    # shared memory, as free(1) counts it), buffers, and the remainder that
    # applications actually hold.
    if "cached" in mem:
        cache = mem.get("cached", 0) + mem.get("sreclaimable", 0) - mem.get("shmem", 0)
        mem["cache"] = max(0, cache)
        mem["buffers"] = mem.get("buffers", 0)
        mem["apps"] = max(0, mem["total"] - mem.get("memfree", 0) - mem["buffers"] - mem["cache"])
    swap["used"] = swap["total"] - swap["free"]

    disk = {}
    try:
        proc = subprocess.run(["df", "-B1", "/"], capture_output=True, text=True, timeout=5)
        parts = proc.stdout.splitlines()[1].split()
        disk = {
            "fs": parts[0],
            "total": int(parts[1]),
            "used": int(parts[2]),
            "avail": int(parts[3]),
            "mount": parts[5],
        }
    except Exception:
        pass

    interfaces = []
    try:
        proc = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=5)
        for iface in json.loads(proc.stdout):
            if iface.get("ifname") == "lo":
                continue
            addrs = [
                {"family": a.get("family"), "addr": a.get("local"), "mask": a.get("prefixlen")}
                for a in iface.get("addr_info", [])
                if a.get("family") in ("inet", "inet6")
            ]
            addrs.sort(key=lambda x: x["family"] != "inet")
            flags = iface.get("flags", [])
            state = iface.get("operstate")
            if state == "UNKNOWN" and "UP" in flags:
                state = "UP"
            interfaces.append({
                "name": iface.get("ifname"),
                "state": state,
                "mac": iface.get("address", ""),
                "addrs": addrs,
            })
    except Exception:
        pass

    dhcp = {"subnet": "", "pools": [], "router": "", "dns": "", "domain": ""}
    try:
        kea = _read_kea()
        d4 = kea.get("Dhcp4", {})
        glob = {}
        for o in d4.get("option-data", []):
            glob[o.get("name")] = o.get("data")
        # The summary describes the LAN's subnet (the one on the LAN
        # interface, else the first). It used to take the LAST subnet4 entry,
        # so with VLANs/OPT networks the Overview showed another network's
        # subnet and pool as "LAN". Every subnet is listed in "subnets".
        subnets = [s for s in d4.get("subnet4", []) if isinstance(s, dict)]
        lan_if = ""
        try:
            lan_if = _lan_iface()
        except Exception:
            pass
        chosen = next((s for s in subnets if lan_if and s.get("interface") == lan_if), None) or (subnets[0] if subnets else None)
        dhcp["subnets"] = []
        for subnet in subnets:
            sopts = dict(glob)
            for o in subnet.get("option-data", []):
                sopts[o.get("name")] = o.get("data")
            dhcp["subnets"].append({
                "subnet": subnet.get("subnet", ""), "interface": subnet.get("interface", ""),
                "pools": [p.get("pool", "") for p in subnet.get("pools", [])],
                "router": sopts.get("routers", ""), "lan": subnet is chosen,
            })
        opts = dict(glob)
        if chosen is not None:
            dhcp["subnet"] = chosen.get("subnet", "")
            dhcp["pools"] = [p.get("pool", "") for p in chosen.get("pools", [])]
            for o in chosen.get("option-data", []):
                opts[o.get("name")] = o.get("data")
        dhcp["router"] = opts.get("routers", "")
        dhcp["dns"] = opts.get("domain-name-servers", "")
        dhcp["domain"] = opts.get("domain-name", "")
    except (OSError, ValueError):
        pass

    dns = {"interfaces": [], "port": 53}
    for path in ("/etc/unbound/unbound.conf.d/router-dns.conf", "/etc/unbound/unbound.conf"):
        try:
            text = read(path)
        except Exception:
            continue
        for line in text.splitlines():
            ls = line.strip()
            if ls.startswith("interface:"):
                dns["interfaces"].append(ls.split(":", 1)[1].strip())
            elif ls.startswith("port:"):
                try:
                    dns["port"] = int(ls.split(":", 1)[1].strip())
                except ValueError:
                    pass

    cpu_temp = None
    try:
        for zone in sorted(os.listdir("/sys/class/thermal")):
            if not zone.startswith("thermal_zone"):
                continue
            base = "/sys/class/thermal/" + zone
            ztype = read(base + "/type")
            if "pkg" in ztype or "x86" in ztype or "cpu" in ztype:
                try:
                    cpu_temp = round(int(read(base + "/temp")) / 1000.0, 1)
                except (ValueError, TypeError):
                    pass
                break
    except OSError:
        pass

    try:
        mon = _mon.get_system_monitor().snapshot()
    except Exception:
        mon = {"cpu_pct": 0.0, "history": []}

    try:
        latency = _mon.get_latency_monitor().stats()
    except Exception:
        latency = {}

    return {
        "ok": True,
        "hostname": uname.nodename,
        "tuxwall_version": _dpkg_version("tuxwall"),
        "os": os_info.get("PRETTY_NAME", ""),
        "kernel": uname.release,
        "arch": uname.machine,
        "uptime": uptime,
        "load": [round(x, 2) for x in os.getloadavg()],
        "cpu": {"model": cpu_model, "cores": cpu_cores, "temp": cpu_temp},
        "mem": mem,
        "swap": swap,
        "disk": disk,
        "interfaces": interfaces,
        "wan": _wan.wan_info(),
        "dhcp": dhcp,
        "dns": dns,
        "latency": latency,
        "usage": {
            "cpu_pct": mon["cpu_pct"],
            "mem_pct": round(mem["used"] * 100.0 / mem["total"], 1) if mem["total"] else 0.0,
            "swap_pct": round(swap["used"] * 100.0 / swap["total"], 1) if swap["total"] else 0.0,
            "disk_pct": round(disk["used"] * 100.0 / disk["total"], 1) if disk.get("total") else 0.0,
            "load": [round(x, 2) for x in os.getloadavg()],
        },
        "history": mon["history"],
    }


HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def set_hostname(name):
    name = (name or "").strip().lower()
    if len(name) > 253 or not HOSTNAME_RE.match(name):
        raise ValueError("Hostname may only contain letters, digits, hyphens and dots")
    proc = subprocess.run(
        ["hostnamectl", "set-hostname", name],
        capture_output=True, text=True, timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "hostnamectl failed").strip())
    return socket.gethostname()


BACKUP_DIR = "/var/lib/tuxwall/backups"

# The dashboard-only backups (/api/backups, /create, /delete, /download,
# /restore) were never used by the UI and could overwrite /var/www/html from
# an uploaded archive. Removed in Backups phase 1 (2026-11-18): they answer
# 410 Gone. System backups live under /api/backups/system/*.
LEGACY_BACKUP_PATHS = frozenset({"/api/backups", "/api/backups/create", "/api/backups/delete",
                                 "/api/backups/download", "/api/backups/restore"})
LEGACY_BACKUP_GONE = {"ok": False, "gone": True,
                      "error": "The dashboard-only backup endpoints were removed; use the system "
                               "backups under System > Backups."}


SYSTEM_BACKUP_DIR = os.path.join(BACKUP_DIR, "system")
SYSTEM_BACKUP_RE = re.compile(r"^system-backup-\d{8}-\d{6}\.tar\.gz$")
SANITIZED_RE = re.compile(r"^sanitized-\d{8}-\d{6}\.tar\.gz$")
UPLOADED_RE = re.compile(r"^uploaded-\d{8}-\d{6}\.tar\.gz$")

# Catalog, retention, job state, sanitizer and restore live in
# includes/backups.py (tested by tools/backup_safety_check.py); this file
# keeps the in-memory progress of the dashboard-started run and the routes.
_system_backup_job = {"running": False, "pct": 0, "step": "", "result": None, "error": None}
_system_backup_lock = threading.Lock()


def _bk_required():
    if _bk is None:
        raise RuntimeError("Backup module unavailable (includes/backups.py failed to import)")


def system_backup_items():
    _bk_required()
    return {"ok": True, "items": _bk.items_listing()}


def _backup_incident_refresh():
    """Open/clear backup:failed right away instead of at the next tick."""
    def run():
        try:
            _alg.run_incident_check()
        except Exception as exc:
            print("[backup] incident refresh failed: %r" % exc, flush=True)
    threading.Thread(target=run, daemon=True).start()


def _system_backup_worker(include, who, trigger="manual"):
    """Run one backup (in this thread) with progress in _system_backup_job.
    Returns the finished run record, or None when another job held the lock."""
    def progress(pct, step):
        with _system_backup_lock:
            _system_backup_job["pct"] = pct
            _system_backup_job["step"] = step
    result = error = run = None
    try:
        run = _bk.run_job(include=include, who=who, trigger=trigger, on_progress=progress)
        if run.get("ok"):
            result = run.get("result")
        else:
            error = run.get("error") or "Backup failed"
    except _bk.Refused as exc:
        error = exc.payload.get("error") or str(exc)
    except Exception as exc:
        error = str(exc) or exc.__class__.__name__
        try:
            run = _bk.record_failure("", trigger, error, who=who)   # still raises backup:failed
        except Exception as rexc:
            print("[backup] could not record the failure: %r" % rexc, flush=True)
    with _system_backup_lock:
        _system_backup_job.update({"running": False, "result": result, "error": error,
                                   "pct": 100 if error else _system_backup_job["pct"]})
    print("[backup] %s system backup by %s: %s" % (trigger, who or "?", result or ("FAILED: %s" % error)), flush=True)
    _backup_incident_refresh()
    return run


def create_system_backup(include=None, who=""):
    _bk_required()
    if include is not None:
        if not isinstance(include, list) or not include:
            raise ValueError("Invalid include list")
        unknown = [a for a in include if a not in _bk.ITEM_BY_ARC]
        if unknown:
            raise ValueError("Unknown config item(s): %s" % ", ".join(str(a) for a in unknown[:3]))
    with _system_backup_lock:
        if _system_backup_job["running"] or _bk.job_is_locked():
            raise ValueError("A system backup is already running")
        _system_backup_job.update({"pct": 0, "step": "Starting", "result": None, "error": None, "running": True})
    threading.Thread(target=_system_backup_worker, args=(include, who), daemon=True).start()
    return {"ok": True, "running": True}


# --- Scheduled backups --------------------------------------------------------
# A thread in this API (not a systemd timer): the schedule is owner-edited
# here and takes effect at once, the run shares the job lock and the live
# progress with the "Create" button, and failures go through the same
# state file -> backup:failed incident -> ntfy path. Missed slots (router
# off at the scheduled time) run once soon after start; see backups.due_slot.
BACKUP_SCHED_START_DELAY = 90
BACKUP_SCHED_TICK = 30


def _backup_scheduled_run(slot):
    with _system_backup_lock:
        if _system_backup_job["running"] or _bk.job_is_locked():
            return False                       # a manual run or USB copy: retry next tick
        _system_backup_job.update({"pct": 0, "step": "Scheduled backup", "result": None, "error": None,
                                   "running": True})
    run = _system_backup_worker(None, "scheduler", trigger="scheduled")
    if run is None:
        with _system_backup_lock:
            _system_backup_job["error"] = None
        return False
    _bk.mark_slot("", slot, run)
    if run.get("ok") and _bk.load_settings()["usb_after"]:
        try:
            dev, err = _bk.usb_detect()
            if dev or err:
                res = _bk.usb_copy(who="scheduler", trigger="scheduled")
                print("[backup] scheduled USB copy: %s%s" % (res.get("file"), " (already there)" if res.get("skipped") else ""),
                      flush=True)
            else:
                print("[backup] scheduled USB copy skipped: no %s stick attached" % _bk.USB_LABEL, flush=True)
        except _bk.Refused as exc:
            print("[backup] scheduled USB copy FAILED: %s" % exc.payload.get("error"), flush=True)
        except Exception as exc:
            print("[backup] scheduled USB copy FAILED: %r" % exc, flush=True)
        _usb_status_cache["t"] = 0
        _backup_incident_refresh()
    return True


def _backup_scheduler_loop():
    time.sleep(BACKUP_SCHED_START_DELAY)
    try:
        err = _bk.usb_cleanup()
        if err:
            print("[backup] %s" % err, flush=True)
    except Exception as exc:
        print("[backup] USB cleanup failed: %r" % exc, flush=True)
    while True:
        try:
            slot = _bk.schedule_due("")
            if slot is not None:
                print("[backup] scheduled backup due (slot %s)" % time.strftime("%Y-%m-%d %H:%M", time.localtime(slot)),
                      flush=True)
                _backup_scheduled_run(slot)
        except Exception as exc:
            print("[backup] scheduler error: %r" % exc, flush=True)
        time.sleep(BACKUP_SCHED_TICK)


def start_backup_scheduler():
    if _bk is None:
        return
    threading.Thread(target=_backup_scheduler_loop, name="backup-scheduler", daemon=True).start()


_usb_status_cache = {"t": 0, "data": None}
_usb_status_lock = threading.Lock()


def _usb_status(force=False):
    with _usb_status_lock:
        if force or not _usb_status_cache["data"] or time.time() - _usb_status_cache["t"] > 10:
            try:
                _usb_status_cache["data"] = _bk.usb_status()
            except Exception as exc:
                _usb_status_cache["data"] = {"present": False, "error": "USB detection failed: %s" % exc,
                                             "label": _bk.USB_LABEL}
            _usb_status_cache["t"] = time.time()
        return dict(_usb_status_cache["data"])


def _public_run(run):
    if not run:
        return None
    keep = ("id", "started", "finished", "running", "ok", "trigger", "who", "result", "error",
            "stderr_tail", "size", "pruned", "integrity")
    out = {k: run.get(k) for k in keep if k in run}
    items = run.get("items")
    out["items"] = items if items == "all" else len(items or [])
    return out


def system_backup_status():
    with _system_backup_lock:
        job = dict(_system_backup_job)
    st = {}
    failed = None
    extra = {}
    if _bk is not None:
        try:
            st = _bk.load_state() if job["running"] else _bk.reconcile_interrupted()
            failed = _bk.failure_incident()
        except Exception as exc:
            print("[backup] state read failed: %r" % exc, flush=True)
        try:
            settings = _bk.load_settings()
            extra = {"stale_days": settings["stale_days"], "usb_after": settings["usb_after"],
                     "schedule": _bk.schedule_info(), "encryption": _bk.encryption_info(),
                     "usb": _usb_status()}
        except Exception as exc:
            print("[backup] settings read failed: %r" % exc, flush=True)
    out = {
        "ok": True,
        "running": job["running"],
        "pct": job["pct"],
        "step": job["step"],
        "result": job["result"],
        "error": job["error"],
        "backups": list_system_backups().get("backups", []),
        "others": list_other_archives(),
        "last_run": _public_run(st.get("last_run")),
        "last_success": _public_run(st.get("last_success")),
        "last_failure": _public_run(st.get("last_failure")),
        "failed": bool(failed),
        "pinned": st.get("pinned") or [],
        "retention": dict(_bk.RETENTION) if _bk else {},
        "stale_days": 8,
    }
    out.update(extra)
    return out


def list_system_backups():
    if _bk is None:
        return {"ok": False, "error": "Backup module unavailable", "backups": []}
    return {"ok": True, "backups": _bk.list_archives()}


def list_other_archives():
    """Sanitized exports and uploads, read-only, for the unified Backups list."""
    if _bk is None:
        return []
    try:
        return _bk.list_archives(regex=_bk.SANITIZED_RE) + _bk.list_archives(regex=_bk.UPLOADED_RE)
    except Exception as exc:
        print("[backup] listing exports/uploads failed: %r" % exc, flush=True)
        return []


def delete_system_backup(filename, who="", client=""):
    base = os.path.basename(filename or "")
    if not (SYSTEM_BACKUP_RE.match(base) or SANITIZED_RE.match(base) or UPLOADED_RE.match(base)):
        raise ValueError("Invalid system backup name")
    path = os.path.join(SYSTEM_BACKUP_DIR, base)
    if not os.path.isfile(path):
        raise FileNotFoundError("Backup not found")
    os.remove(path)
    if _bk is not None:
        try:
            _bk.forget_archive("", base)
            if base in (_bk.load_state().get("pinned") or []):
                _bk.set_pinned("", base, False, who=who)
            _bk.audit("", "delete", who=who, client=client, archive=base)
        except Exception:
            pass
    return {"ok": True, "deleted": base}


# --- SQM / traffic shaping (CAKE on WAN + IFB): www/includes/sqm.py ----------
import sqm as _sqm  # noqa: E402
# late-bound like the module globals the code used before the move (tests replace _LATENCY)
_sqm.bind(TUXWALL_VERSION, _mon.LATENCY_TARGET, lambda: _mon._LATENCY, lambda: _wan.primary_wan(), _bwm.BandwidthMonitor,
          _bwm._bw_kib, _bwm._bw_uint)
from sqm import (sqm_apply, sqm_history, sqm_ookla_accept, sqm_ookla_options, sqm_speedtest_start,  # noqa: E402
                 sqm_speedtest_status, sqm_status, sqm_test_options, sqm_tests_view, start_sqm_stats)


def _system_backup_path(filename, sanitized=False):
    base = os.path.basename(filename or "")
    if not (SYSTEM_BACKUP_RE.match(base) or UPLOADED_RE.match(base) or
            (sanitized and SANITIZED_RE.match(base))):
        raise ValueError("Invalid system backup name")
    path = os.path.join(SYSTEM_BACKUP_DIR, base)
    if not os.path.isfile(path):
        raise ValueError("System backup not found")
    return base, path


def upload_system_backup(raw, who="", passphrase=None):
    """Validate (gzip, member-count and decompressed-size limits, no unsafe
    members, SHA256SUMS) and store an uploaded system backup (root-only).
    Encrypted (.gpg) uploads are decrypted with the given or stored passphrase."""
    _bk_required()
    res = _bk.store_upload("", raw, who=who, passphrase=passphrase or None)
    try:
        res["services"] = _bk.services_in(res.get("files") or [])
    except Exception:
        pass
    return res


def system_backup_contents(filename):
    _bk_required()
    base, path = _system_backup_path(filename)
    _bk.check_archive(path, strict=bool(UPLOADED_RE.match(base)))
    integ = _bk.check_integrity("", base, path)
    files = _bk.contents(path)
    return {"ok": True, "backup": base, "files": files, "services": _bk.services_in(files),
            "integrity": integ["status"], "integrity_summary": _bk.integrity_summary(integ)}


def download_system_backup_member(filename, member):
    """(member name, bytes) - read in memory with a size cap, no temp file."""
    _bk_required()
    base, path = _system_backup_path(filename)
    name, _m, data = _bk.read_member(path, member, limit=_bk.DOWNLOAD_MEMBER_MAX)
    return name, data


def preview_system_restore(filename, member):
    _bk_required()
    base, path = _system_backup_path(filename)
    _bk.check_archive(path, strict=bool(UPLOADED_RE.match(base)))
    _bk.require_intact("", base, path)
    return _bk.restore_preview("", path, base, member)


def restore_system_backup_member(filename, member, who="", client="", confirm_strict=False,
                                 expect_new=None, expect_old=None):
    """Single-file restore through backups.restore_apply: needs the preview
    hashes, a second confirm for strict paths, writes atomically with safe
    permissions, keeps a pre-restore copy and audits. Firewall files are
    refused here (import them as a firewall snapshot instead). Services are
    never restarted automatically."""
    _bk_required()
    base, path = _system_backup_path(filename)
    _bk.require_intact("", base, path)
    res = _bk.restore_apply("", path, base, member, who=who, client=client,
                            confirm_strict=confirm_strict, expect_new=expect_new, expect_old=expect_old)
    res["units"] = _bk.unit_plan([res.get("restart_required")])
    print("[backup] RESTORE-FILE /%s from %s by %s (pre-restore copy: %s)"
          % (res["restored"], base, who or "?", res.get("pre_restore") or "none, new file"), flush=True)
    return res


def preview_system_restore_many(filename, files=None, service=None):
    _bk_required()
    base, path = _system_backup_path(filename)
    _bk.check_archive(path, strict=bool(UPLOADED_RE.match(base)))
    _bk.require_intact("", base, path)
    if service is not None and not isinstance(service, str):
        raise ValueError("Invalid service")
    return _bk.restore_preview_many("", path, base, members=files, service=service or None)


def restore_system_backup_many(filename, files, who="", client="", confirm_strict=False):
    """Several files in one apply (see backups.restore_apply_many): all
    hashes checked first, one pre-restore folder, atomic per file, rollback
    of the written files if one fails. Never restarts anything."""
    _bk_required()
    base, path = _system_backup_path(filename)
    _bk.require_intact("", base, path)
    res = _bk.restore_apply_many("", path, base, files, who=who, client=client, confirm_strict=confirm_strict)
    print("[backup] RESTORE-FILES %d file(s) from %s by %s (pre-restore copies: %s)"
          % (len(res["restored"]), base, who or "?", res.get("pre_restore") or "none, new files"), flush=True)
    return res


def _defer_self_reload(cmd):
    def run():
        time.sleep(1.5)
        try:
            subprocess.run(cmd, capture_output=True, timeout=60)
        except Exception as exc:
            print("[backup] deferred %s failed: %r" % (" ".join(cmd), exc), flush=True)
    threading.Thread(target=run, daemon=True).start()


def backup_service_action(unit, confirm_critical=False, who="", client=""):
    _bk_required()
    res = _bk.run_unit_action("", unit, confirm_critical=confirm_critical, who=who, client=client,
                              defer=_defer_self_reload)
    print("[backup] SERVICE-ACTION %s %s by %s" % (res.get("action"), unit, who or "?"), flush=True)
    return res


def verify_system_backup(filename):
    _bk_required()
    base, path = _system_backup_path(filename, sanitized=True)
    res = _bk.check_integrity("", base, path, force=True)
    return {"ok": True, "name": base, "integrity": res["status"], "summary": _bk.integrity_summary(res),
            "sha256": res.get("sha256"), "files": res.get("files")}


def import_system_backup_firewall(filename, identity=None, client_ip=""):
    """Turn the firewall files of a system backup (etc/ufw rules, defaults,
    iptables dumps) into an uploaded firewall snapshot. Nothing is applied:
    restore happens in Firewall > Settings > Snapshots (preview, guard,
    automatic snapshot first, 60 s confirm-or-revert)."""
    _bk_required()
    if _fw_snap is None:
        raise RuntimeError("Firewall snapshot module unavailable")
    who = (identity or {}).get("username", "")
    base, path = _system_backup_path(filename)
    _bk.require_intact("", base, path)
    files, raw, notes = _bk.firewall_snapshot_files("", path)
    ufw = {k: files.get(k, "") for k in _fw_snap.UFW_FILES}
    errs = _fw_snap.validate_files({k: v for k, v in ufw.items() if v})
    if errs:
        raise _bk.Refused(409, {"ok": False, "error": "The firewall files in this backup failed validation: "
                                + "; ".join(errs[:3])})
    m = _fw_snap.create(_fw._fw_ctx(client_ip), note="From system backup %s" % base, kind="upload", who=who,
                        version=TUXWALL_VERSION, files=ufw, raw=raw)
    _bk.audit("", "firewall-import", who=who, client=client_ip, archive=base, snapshot=m.get("id"))
    print("[backup] FW-IMPORT %s -> firewall snapshot %s by %s" % (base, m.get("id"), who or "?"), flush=True)
    return {"ok": True, "id": m.get("id"), "snapshot": m, "notes": notes,
            "message": "Imported as firewall snapshot %s. Preview and restore it in Firewall > Settings > "
                       "Snapshots (guard check, 60 s confirm-or-revert)." % m.get("id")}


def sanitize_system_backup(filename, who=""):
    """Shareable copy with secrets removed; refuses to write an export that
    fails its own secret re-scan."""
    _bk_required()
    base, path = _system_backup_path(filename)
    _bk.check_archive(path, strict=bool(UPLOADED_RE.match(base)))
    return dict(_bk.sanitize_to_dir("", path, base, who=who), ok=True)


def backup_settings_save(body, who=""):
    _bk_required()
    patch = {k: body[k] for k in ("schedule", "usb_after", "stale_days") if k in body}
    if not patch:
        raise ValueError("Nothing to save")
    _bk.save_settings("", patch, who=who)
    _backup_incident_refresh()
    st = system_backup_status()
    return {"ok": True, "schedule": st.get("schedule"), "usb_after": st.get("usb_after"),
            "stale_days": st.get("stale_days")}


def backup_encryption_save(body, who=""):
    _bk_required()
    action = body.get("action")
    if action == "set":
        info = _bk.set_passphrase("", body.get("passphrase"), who=who)
    elif action == "remove":
        info = _bk.clear_passphrase("", who=who)
    else:
        raise ValueError("Unknown action")
    print("[backup] encryption passphrase %s by %s" % ("set" if action == "set" else "removed", who or "?"),
          flush=True)
    return {"ok": True, "encryption": info}


def backup_usb_copy(body, who=""):
    _bk_required()
    name = body.get("name") or None
    if name is not None and not SYSTEM_BACKUP_RE.match(os.path.basename(name)):
        raise ValueError("Only system backups are copied to the stick")
    with _system_backup_lock:
        if _system_backup_job["running"]:
            raise _bk.Refused(409, {"ok": False, "error": "A system backup is running; copy when it has finished"})
    try:
        res = _bk.usb_copy(name=os.path.basename(name) if name else None, who=who, trigger="manual")
    finally:
        _usb_status_cache["t"] = 0
    print("[backup] USB-COPY %s by %s (%s)" % (res.get("file"), who or "?",
                                              "already there" if res.get("skipped") else "copied, verified"), flush=True)
    return res


def backup_usb_check():
    _bk_required()
    try:
        return _bk.usb_check()
    finally:
        _usb_status_cache["t"] = 0


UNBOUND_ROUTER_CONF = "/etc/unbound/unbound.conf.d/router-dns.conf"


def _kea_single_subnet():
    """Return (kea_data, d4, subnet); only single-subnet setups are
    form-editable — anything else must use the raw editor."""
    kea = _read_kea()
    d4 = kea.get("Dhcp4", {})
    subnets = d4.get("subnet4", [])
    if len(subnets) != 1:
        raise ValueError(
            "Form editing covers a single subnet (found %d) — "
            "use the raw file editor." % len(subnets))
    return kea, d4, subnets[0]


def _kea_opt(subnet, d4, name):
    for o in subnet.get("option-data", []):
        if o.get("name") == name:
            return o.get("data", "")
    for o in d4.get("option-data", []):
        if o.get("name") == name:
            return o.get("data", "")
    return ""


def _kea_set_opt(subnet, name, data):
    for o in subnet.setdefault("option-data", []):
        if o.get("name") == name:
            o["data"] = data
            return
    subnet["option-data"].append({"name": name, "data": data})


def get_dhcp_form():
    kea, d4, subnet = _kea_single_subnet()
    pools = subnet.get("pools", [])
    if len(pools) != 1 or "-" not in str(pools[0].get("pool", "")):
        raise ValueError(
            "Form editing covers a single START-END pool — "
            "use the raw file editor.")
    start, end = [p.strip() for p in
                  str(pools[0]["pool"]).split("-", 1)]
    lifetime = subnet.get("valid-lifetime", d4.get("valid-lifetime", ""))
    return {
        "ok": True,
        "subnet": subnet.get("subnet", ""),
        "pool_start": start,
        "pool_end": end,
        "router": _kea_opt(subnet, d4, "routers"),
        "dns": _kea_opt(subnet, d4, "domain-name-servers"),
        "domain": _kea_opt(subnet, d4, "domain-name"),
        "valid_lifetime": str(lifetime),
        "reservations": len(subnet.get("reservations", [])),
    }


def save_dhcp_form(body):
    kea, d4, subnet = _kea_single_subnet()
    pools = subnet.get("pools", [])
    if len(pools) != 1:
        raise ValueError("Expected a single pool — use the raw file editor.")

    try:
        net = ipaddress.IPv4Network((body.get("subnet") or "").strip(),
                                    strict=False)
    except ValueError:
        raise ValueError("Invalid subnet CIDR (e.g. 192.168.1.0/24)")
    try:
        start = ipaddress.IPv4Address((body.get("pool_start") or "").strip())
        end = ipaddress.IPv4Address((body.get("pool_end") or "").strip())
    except ValueError:
        raise ValueError("Pool start/end must be IPv4 addresses")
    if start not in net or end not in net:
        raise ValueError("Pool must lie inside the subnet")
    if int(start) > int(end):
        raise ValueError("Pool start must not exceed pool end")
    try:
        router = ipaddress.IPv4Address((body.get("router") or "").strip())
    except ValueError:
        raise ValueError("Invalid router IP address")
    if router not in net:
        raise ValueError("Router must lie inside the subnet")
    dns_list = [d.strip() for d in
                str(body.get("dns") or "").replace(",", " ").split()]
    if not dns_list:
        raise ValueError("At least one DNS server is required")
    for d in dns_list:
        try:
            ipaddress.ip_address(d)
        except ValueError:
            raise ValueError("Invalid DNS server address: %s" % d)
    domain = (body.get("domain") or "").strip()
    if domain and not HOSTNAME_RE.match(domain):
        raise ValueError("Invalid domain name")
    lifetime_raw = str(body.get("valid_lifetime") or "").strip()
    try:
        lifetime = int(lifetime_raw)
    except ValueError:
        raise ValueError("Lease time must be a number of seconds")
    if not 60 <= lifetime <= 31536000:
        raise ValueError("Lease time must be 60..31536000 seconds")

    subnet["subnet"] = str(net)
    pools[0]["pool"] = "%s-%s" % (start, end)
    _kea_set_opt(subnet, "routers", str(router))
    _kea_set_opt(subnet, "domain-name-servers", ", ".join(dns_list))
    if domain:
        _kea_set_opt(subnet, "domain-name", domain)
    else:
        subnet["option-data"] = [o for o in subnet.get("option-data", [])
                                 if o.get("name") != "domain-name"]
    if "valid-lifetime" in subnet:
        subnet["valid-lifetime"] = lifetime
    elif "valid-lifetime" in d4:
        d4["valid-lifetime"] = lifetime
    else:
        subnet["valid-lifetime"] = lifetime

    warnings = []
    for r in subnet.get("reservations", []):
        try:
            rip = ipaddress.IPv4Address(r.get("ip-address", ""))
        except ValueError:
            continue
        if rip not in net:
            warnings.append(
                "Reservation %s is outside the new subnet" % rip)

    bak = KEA_CONF + ".bak-" + time.strftime("%Y%m%d%H%M%S")
    shutil.copy2(KEA_CONF, bak)
    _write_kea(kea)
    try:
        _reload_kea()
    except Exception as exc:
        shutil.copy2(bak, KEA_CONF)
        try:
            _reload_kea()
        except Exception:
            pass
        raise RuntimeError("Kea rejected the config, restored backup: %s"
                           % exc)
    _dhcp_sync_record(subnet.get("interface"), pools[0]["pool"], dns_list, lifetime, domain)
    out = get_dhcp_form()
    out["backup"] = bak
    out["warnings"] = warnings
    return out


def _iface_ipv4_addrs():
    """Map interface name -> list of IPv4Network its addresses belong to."""
    out = {}
    try:
        proc = subprocess.run(["ip", "-j", "addr"], capture_output=True,
                              text=True, timeout=5)
        for iface in json.loads(proc.stdout or "[]"):
            name = iface.get("ifname", "")
            nets = []
            for a in iface.get("addr_info", []):
                if a.get("family") != "inet":
                    continue
                try:
                    nets.append(ipaddress.IPv4Interface(
                        "%s/%s" % (a.get("local"), a.get("prefixlen"))).network)
                except ValueError:
                    continue
            out[name] = nets
    except Exception:
        pass
    return out


def list_dhcp_subnets():
    """All Kea subnet4 entries with pool/option summary + live interface match."""
    kea = _read_kea()
    d4 = kea.get("Dhcp4", {})
    ifaces = _iface_ipv4_addrs()
    wan = _wan.primary_wan()
    subnets = []
    for idx, subnet in enumerate(d4.get("subnet4", [])):
        try:
            net = ipaddress.IPv4Network(subnet.get("subnet", ""), strict=False)
            net_s = str(net)
        except ValueError:
            net, net_s = None, subnet.get("subnet", "")
        bound = subnet.get("interface", "")
        serving = [n for n, nets in ifaces.items()
                   if net and any(x == net for x in nets)]
        pools = []
        for p in subnet.get("pools", []):
            pools.append(p.get("pool", "") if isinstance(p, dict) else str(p))
        subnets.append({
            "key": idx,
            "id": subnet.get("id"),
            "subnet": net_s,
            "interface": bound,
            "serving_ifaces": serving,
            "pools": pools,
            "router": _kea_opt(subnet, d4, "routers"),
            "dns": _kea_opt(subnet, d4, "domain-name-servers"),
            "domain": _kea_opt(subnet, d4, "domain-name"),
            "lease_time": str(subnet.get("valid-lifetime",
                                         d4.get("valid-lifetime", ""))),
            "reservations": len(subnet.get("reservations", [])),
        })
    candidates = [{"name": n, "nets": [str(x) for x in nets],
                   "is_wan": n == wan}
                  for n, nets in sorted(ifaces.items())
                  if n != "lo" and nets]
    managed = False
    try:
        managed = bool(_topology is not None and _topology.has_file())
    except Exception:
        pass
    # managed: Interfaces > Networks edits the same address ranges (the pane links there)
    return {"ok": True, "subnets": subnets, "interfaces": candidates,
            "wan": wan, "managed": managed}


def save_dhcp_subnet(body):
    """Create or update one Kea subnet4 bound to an interface.

    body: {key?, interface, subnet, pool_start, pool_end, router, dns,
           domain?, lease_time?}. Backup + reload with rollback on failure.
    """
    kea = _read_kea()
    d4 = kea.get("Dhcp4", {})
    subnets = d4.setdefault("subnet4", [])
    raw_key = body.get("key")
    if raw_key in (None, ""):
        target = None
    else:
        try:
            target = subnets[int(raw_key)]
        except (ValueError, IndexError):
            raise ValueError("Unknown subnet")
    iface = (body.get("interface") or "").strip()
    if not re.match(r"^[a-zA-Z0-9_.-]{1,16}$", iface):
        raise ValueError("Invalid interface name")
    ifaces = _iface_ipv4_addrs()
    if iface not in ifaces:
        raise ValueError("Interface %s not found" % iface)
    try:
        net = ipaddress.IPv4Network((body.get("subnet") or "").strip(),
                                    strict=False)
    except ValueError:
        raise ValueError("Invalid subnet CIDR (e.g. 192.168.10.0/24)")
    if not any(x == net for x in ifaces[iface]):
        raise ValueError(
            "Interface %s has no address in %s — assign it first" % (iface, net))
    try:
        start = ipaddress.IPv4Address((body.get("pool_start") or "").strip())
        end = ipaddress.IPv4Address((body.get("pool_end") or "").strip())
    except ValueError:
        raise ValueError("Pool start/end must be IPv4 addresses")
    if start not in net or end not in net:
        raise ValueError("Pool must lie inside the subnet")
    if int(start) > int(end):
        raise ValueError("Pool start must not exceed pool end")
    if int(start) == int(net.network_address) or \
            int(end) == int(net.broadcast_address):
        raise ValueError("Pool must not include network/broadcast address")
    try:
        router = ipaddress.IPv4Address((body.get("router") or "").strip())
    except ValueError:
        raise ValueError("Invalid router IP address")
    if router not in net:
        raise ValueError("Router must lie inside the subnet")
    dns_list = [d.strip() for d in
                str(body.get("dns") or "").replace(",", " ").split()]
    if not dns_list:
        raise ValueError("At least one DNS server is required")
    for d in dns_list:
        try:
            ipaddress.ip_address(d)
        except ValueError:
            raise ValueError("Invalid DNS server address: %s" % d)
    domain = (body.get("domain") or "").strip()
    if domain and not HOSTNAME_RE.match(domain):
        raise ValueError("Invalid domain name")
    lease_raw = str(body.get("lease_time") or body.get("valid_lifetime")
                    or "").strip()
    lease = None
    if lease_raw:
        try:
            lease = int(lease_raw)
        except ValueError:
            raise ValueError("Lease time must be a number of seconds")
        if not 60 <= lease <= 31536000:
            raise ValueError("Lease time must be 60..31536000 seconds")
    for idx, other in enumerate(subnets):
        if target is not None and other is target:
            continue
        try:
            onet = ipaddress.IPv4Network(other.get("subnet", ""), strict=False)
        except ValueError:
            continue
        if net.overlaps(onet):
            raise ValueError("Subnet overlaps %s" % onet)
        if (other.get("interface", "") or "") == iface and \
                str(other.get("subnet", "")) != str(net):
            raise ValueError("Interface %s already serves %s" %
                             (iface, other.get("subnet", "")))

    # Sync the subnet's interface into the top-level interfaces-config:
    # Kea only listens on listed interfaces, so a subnet bound to an
    # interface that is not listed (e.g. a newly created VLAN) would never
    # get DHCP service even though everything else looks correct.
    ifaces_cfg = d4.setdefault("interfaces-config", {})
    iface_list = ifaces_cfg.setdefault("interfaces", [])
    if iface not in iface_list:
        iface_list.append(iface)

    entry = target if target is not None else {}
    entry["subnet"] = str(net)
    entry["interface"] = iface
    if "id" not in entry:
        used = {s.get("id") for s in subnets if isinstance(s.get("id"), int)}
        nid = 1
        while nid in used:
            nid += 1
        entry["id"] = nid
    entry["pools"] = [{"pool": "%s-%s" % (start, end)}]
    _kea_set_opt(entry, "routers", str(router))
    _kea_set_opt(entry, "domain-name-servers", ", ".join(dns_list))
    if domain:
        _kea_set_opt(entry, "domain-name", domain)
    else:
        entry["option-data"] = [o for o in entry.get("option-data", [])
                                if o.get("name") != "domain-name"]
    if lease is not None:
        entry["valid-lifetime"] = lease
    if target is None:
        subnets.append(entry)

    warnings = []
    for r in entry.get("reservations", []):
        try:
            rip = ipaddress.IPv4Address(r.get("ip-address", ""))
        except ValueError:
            continue
        if rip not in net:
            warnings.append("Reservation %s is outside the subnet" % rip)
    bak = KEA_CONF + ".bak-" + time.strftime("%Y%m%d%H%M%S")
    shutil.copy2(KEA_CONF, bak)
    _write_kea(kea)
    try:
        _reload_kea()
    except Exception as exc:
        shutil.copy2(bak, KEA_CONF)
        try:
            _reload_kea()
        except Exception:
            pass
        raise RuntimeError("Kea rejected the config, restored backup: %s"
                           % exc)
    _dhcp_sync_record(iface, entry["pools"][0]["pool"], dns_list, lease, domain)
    out = list_dhcp_subnets()
    out["backup"] = bak
    out["warnings"] = warnings
    return out


def _dhcp_sync_record(iface, pool, dns=None, lease=None, domain=None):
    """What is saved on the DHCP page (range, DNS servers, lease time, domain) is what Interfaces >
    Networks shows and re-applies."""
    try:
        if _topology is not None and _topology.has_file():
            _topology.sync_dhcp(iface, pool, dns, lease, domain=domain)
    except Exception:
        pass


def _unbound_read_lines():
    try:
        with open(UNBOUND_ROUTER_CONF) as f:
            return f.read().splitlines()
    except OSError as exc:
        raise RuntimeError(str(exc))


def get_unbound_form():
    lines = _unbound_read_lines()
    interfaces, forwarders, fz_names = [], [], []
    port, do_ip4, do_ip6 = 53, True, True
    tls_upstream = False
    in_fz = False
    for raw in lines:
        ls = raw.strip()
        if not ls or ls.startswith("#"):
            if in_fz and not raw[:1].isspace():
                in_fz = False
            continue
        if ls.startswith("forward-zone:"):
            in_fz = True
            continue
        if in_fz:
            if ls.startswith("name:"):
                fz_names.append(ls.split(":", 1)[1].strip().strip('"'))
            elif ls.startswith("forward-addr:"):
                forwarders.append(ls.split(":", 1)[1].strip())
            elif ls.startswith("forward-tls-upstream:") and \
                    ls.split(":", 1)[1].strip().lower() == "yes":
                tls_upstream = True
            continue
        if ls.startswith("interface:"):
            interfaces.append(ls.split(":", 1)[1].strip())
        elif ls.startswith("port:"):
            try:
                port = int(ls.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif ls.startswith("do-ip4:"):
            do_ip4 = ls.split(":", 1)[1].strip().lower() == "yes"
        elif ls.startswith("do-ip6:"):
            do_ip6 = ls.split(":", 1)[1].strip().lower() == "yes"
    foreign = [n for n in fz_names if n not in ('"."', ".")]
    if foreign:
        raise ValueError(
            "Custom forward zones present (%s) — use the raw file editor."
            % ", ".join(foreign))
    return {
        "ok": True,
        "interfaces": interfaces,
        "port": port,
        "do_ip4": do_ip4,
        "do_ip6": do_ip6,
        "forwarders": forwarders,
        "tls_upstream": tls_upstream,
        "mode": "forward" if forwarders else "recursive",
    }


def save_unbound_form(body):
    ifaces = []
    for line in str(body.get("interfaces") or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ipaddress.ip_address(line)
        except ValueError:
            raise ValueError("Invalid listen address: %s" % line)
        if line not in ifaces:
            ifaces.append(line)
    if not ifaces:
        raise ValueError("At least one listen address is required")
    try:
        port = int(str(body.get("port") or "").strip())
    except ValueError:
        raise ValueError("Port must be a number")
    if not 1 <= port <= 65535:
        raise ValueError("Port must be 1..65535")
    do_ip4 = bool(body.get("do_ip4"))
    do_ip6 = bool(body.get("do_ip6"))
    if not (do_ip4 or do_ip6):
        raise ValueError("Enable at least one of IPv4 / IPv6")
    forwarders = []
    tls_used = False
    for line in str(body.get("forwarders") or "").splitlines():
        line = line.strip()
        if not line:
            continue
        # Accept the extended unbound forward-addr syntax:
        #   IP[@port][#tls-auth-name]   e.g. 1.1.1.1@853#cloudflare-dns.com
        # A #tls-auth-name turns on tls-upstream for the forward zone.
        addr = line
        auth = ""
        if "#" in addr:
            addr, auth = addr.split("#", 1)
            auth = auth.strip()
        fwd_port = None
        if "@" in addr:
            addr, p = addr.rsplit("@", 1)
            try:
                fwd_port = int(p.strip())
            except ValueError:
                raise ValueError("Invalid forwarder port in: %s" % line)
            if not 1 <= fwd_port <= 65535:
                raise ValueError("Invalid forwarder port in: %s" % line)
        try:
            ipaddress.ip_address(addr.strip())
        except ValueError:
            raise ValueError("Invalid forwarder address: %s" % line)
        if "#" in line and not auth:
            raise ValueError("Missing TLS auth name in: %s" % line)
        if auth:
            if not re.match(r"^[A-Za-z0-9._-]+$", auth):
                raise ValueError("Invalid TLS auth name in: %s" % line)
            tls_used = True
        if line not in forwarders:
            forwarders.append(line)

    lines = _unbound_read_lines()
    out, seen_iface, seen_port = [], False, False
    in_fz, skip_fz = False, False
    for raw in lines:
        ls = raw.strip()
        if ls.startswith("forward-zone:"):
            in_fz, skip_fz = True, True
            continue
        if in_fz:
            if raw[:1].isspace() or not ls or ls.startswith("#"):
                continue
            in_fz, skip_fz = False, False
        if skip_fz:
            continue
        if ls.startswith("interface:"):
            if not seen_iface:
                out.extend("    interface: %s" % i for i in ifaces)
                seen_iface = True
            continue
        if ls.startswith("port:") and not seen_port:
            out.append("    port: %d" % port)
            seen_port = True
            continue
        if ls.startswith("do-ip4:"):
            out.append("    do-ip4: %s" % ("yes" if do_ip4 else "no"))
            continue
        if ls.startswith("do-ip6:"):
            out.append("    do-ip6: %s" % ("yes" if do_ip6 else "no"))
            continue
        out.append(raw)
    if not seen_iface:
        out.append("server:")
        out.extend("    interface: %s" % i for i in ifaces)
    if not seen_port:
        out.append("    port: %d" % port)
    if forwarders:
        if tls_used:
            # tls-cert-bundle is a server: option; forward-tls-upstream
            # is the forward-zone option that enables DoT for it.
            out.append("")
            out.append("server:")
            out.append("    tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt")
        out.append("")
        out.append('forward-zone:')
        out.append('    name: "."')
        if tls_used:
            out.append('    forward-tls-upstream: yes')
        out.extend("    forward-addr: %s" % f for f in forwarders)

    bak = UNBOUND_ROUTER_CONF + ".bak-" + time.strftime("%Y%m%d%H%M%S")
    shutil.copy2(UNBOUND_ROUTER_CONF, bak)
    tmp = UNBOUND_ROUTER_CONF + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(out) + "\n")
    os.replace(tmp, UNBOUND_ROUTER_CONF)
    try:
        reload_unbound()
    except Exception as exc:
        shutil.copy2(bak, UNBOUND_ROUTER_CONF)
        raise RuntimeError("Unbound rejected the config, restored backup: %s"
                           % exc)
    form = get_unbound_form()
    form["backup"] = bak
    return form


CONFIG_FILES = {
    "kea": {"path": "/etc/kea/kea-dhcp4.conf", "svc": "kea-dhcp4-server"},
    "unbound": {"path": "/etc/unbound/unbound.conf.d/router-dns.conf", "svc": "unbound"},
}


def read_config(kind):
    cfg = CONFIG_FILES.get(kind)
    if not cfg:
        raise ValueError("Unknown config")
    try:
        with open(cfg["path"], "r") as f:
            content = f.read()
    except OSError as exc:
        raise RuntimeError(str(exc))
    return {"path": cfg["path"], "service": cfg["svc"], "content": content}


def write_config(kind, content):
    cfg = CONFIG_FILES.get(kind)
    if not cfg:
        raise ValueError("Unknown config")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Config is empty")
    if len(content) > 262144:
        raise ValueError("Config too large")
    path = cfg["path"]
    bak = path + ".bak-" + time.strftime("%Y%m%d%H%M%S")
    shutil.copy2(path, bak)
    with open(path, "w") as f:
        f.write(content)
    proc = subprocess.run(
        ["systemctl", "restart", cfg["svc"]],
        capture_output=True, text=True, timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "Failed to restart {}".format(cfg["svc"])).strip())
    return {"path": path, "backup": bak, "service": cfg["svc"]}


# ---- System updates / reboot ----
UPDATE_STATE = {
    "running": False,
    "op": None,
    "percent": 0,
    "phase": "",
    "exit_code": None,
    "log": [],
    "last_check": None,
    "last_check_ok": None,
    "last_upgrade": None,
}
UPDATE_LOCK = threading.Lock()
_UPGRADABLE_CACHE = {"ts": 0, "count": -1}


def _upd_set(**kw):
    with UPDATE_LOCK:
        UPDATE_STATE.update(kw)


def _upd_append(line):
    with UPDATE_LOCK:
        UPDATE_STATE["log"].append(line)
        if len(UPDATE_STATE["log"]) > 300:
            del UPDATE_STATE["log"][:-300]


def _count_upgradable():
    now = time.time()
    if now - _UPGRADABLE_CACHE["ts"] < 30:
        return _UPGRADABLE_CACHE["count"]
    count = -1
    try:
        proc = subprocess.run(["apt", "list", "--upgradable"], capture_output=True, text=True, timeout=25)
        count = sum(1 for l in proc.stdout.splitlines() if "upgradable" in l)
    except Exception:
        count = -1
    _UPGRADABLE_CACHE.update(ts=now, count=count)
    return count


def _apt_exec(args, pct_start, pct_end):
    env = dict(os.environ)
    env["DEBIAN_FRONTEND"] = "noninteractive"
    # tuxwall.service sandboxes the API (ProtectSystem=full), and apt dies
    # with EROFS mid-transaction once a package writes outside the sandbox
    # - observed live: openssh's packaging stopped ssh.service first, the
    # upgrade then died half-installed and the gateway lost SSH until a
    # manual unsandboxed 'apt --fix-broken'. So run apt in a transient
    # systemd unit instead: outside the service sandbox, output streamed
    # back (--pipe), waited on (--wait), cleaned up on exit (--collect).
    # Fall back to in-process only when systemd-run is unavailable.
    if shutil.which("systemd-run"):
        args = ["systemd-run", "--pipe", "--wait", "--collect",
                "-p", "Environment=DEBIAN_FRONTEND=noninteractive"] + args
    proc = subprocess.Popen(
        args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
        bufsize=1,
    )
    half = (pct_start + pct_end) / 2.0
    for line in proc.stdout:
        line = line.rstrip("\n")
        _upd_append(line)
        pct = None
        m = re.search(r"\((\d+)\s+of\s+(\d+)\)", line)
        if m:
            k, n = int(m.group(1)), int(m.group(2))
            if n > 0:
                pct = pct_start + (pct_end - pct_start) * (0.5 + 0.5 * (k / n))
        elif line.startswith("Get:") or "Preparing to unpack" in line:
            pct = half
        elif "Setting up " in line:
            pct = pct_end - 1
        if pct is not None:
            _upd_set(percent=max(pct_start, min(pct_end, round(pct))))
    code = proc.wait()
    return code


def _apt_worker(op):
    if op == "check":
        _upd_set(running=True, op="check", percent=0, phase="apt update", exit_code=None, log=[])
        code = _apt_exec(["apt-get", "update"], 0, 20)
        if code == 0:
            count = _count_upgradable()
            _upd_set(percent=100, phase="done", exit_code=0, last_check=time.time(), last_check_ok=True)
            _upd_append("Check complete: {} package(s) upgradable.".format(count if count >= 0 else "?"))
        else:
            _upd_set(percent=100, phase="failed", exit_code=code, last_check=time.time(), last_check_ok=False)
        _upd_set(running=False)
    else:
        _upd_set(running=True, op="apply", percent=0, phase="apt update", exit_code=None, log=[])
        code = _apt_exec(["apt-get", "update"], 0, 15)
        if code != 0:
            _upd_set(percent=100, phase="failed (apt update)", exit_code=code)
            _upd_set(running=False)
            return
        _upd_set(phase="apt upgrade")
        code = _apt_exec(
            ["apt-get", "dist-upgrade", "-y", "-o", "Dpkg::Options::=--force-confold"],
            15, 100,
        )
        if code == 0:
            _upd_set(phase="done", exit_code=0, percent=100, last_upgrade=time.time())
            _upd_append("System update complete.")
        else:
            _upd_set(phase="failed", exit_code=code)
        _upd_set(running=False)


def _distro_name():
    try:
        with open("/etc/os-release") as f:
            for line in f:
                k, _, v = line.partition("=")
                if k == "PRETTY_NAME":
                    return v.strip().strip('"')
    except OSError:
        pass
    return "Ubuntu"


def updates_snapshot():
    with UPDATE_LOCK:
        return {
            "ok": True,
            "distro": _distro_name(),
            "running": UPDATE_STATE["running"],
            "op": UPDATE_STATE["op"],
            "percent": UPDATE_STATE["percent"],
            "phase": UPDATE_STATE["phase"],
            "exit_code": UPDATE_STATE["exit_code"],
            "log": list(UPDATE_STATE["log"])[-50:],
            "last_check": UPDATE_STATE["last_check"],
            "last_check_ok": UPDATE_STATE["last_check_ok"],
            "last_upgrade": UPDATE_STATE["last_upgrade"],
            "upgradable": _count_upgradable(),
            "kernel": os.uname().release,
        }


def start_update(op):
    with UPDATE_LOCK:
        if UPDATE_STATE["running"]:
            raise RuntimeError("An update is already in progress")
        UPDATE_STATE["log"] = []
    threading.Thread(target=_apt_worker, args=(op,), daemon=True).start()
    return {"ok": True, "started": op}


def system_reboot():
    subprocess.Popen(["systemctl", "reboot", "--no-block"])
    return {"ok": True, "rebooting": True}


# ---- Server logs ----
LOG_SOURCES = [
    {"id": "system", "name": "System (all journal)"},
    {"id": "tuxwall", "name": "TuxWall API"},
    {"id": "kea-dhcp4", "name": "Kea DHCP"},
    {"id": "unbound", "name": "Unbound DNS"},
    {"id": "nginx", "name": "Nginx"},
    {"id": "crowdsec", "name": "CrowdSec"},
    {"id": "wg0", "name": "WireGuard (wg0)"},
    {"id": "networkd", "name": "systemd-networkd"},
    {"id": "unattended", "name": "Unattended upgrades"},
    {"id": "syslog", "name": "System log (syslog)"},
    {"id": "dmesg", "name": "Kernel ring buffer"},
]

LOG_UNITS = {
    "tuxwall": "tuxwall",
    "kea-dhcp4": "kea-dhcp4-server",
    "unbound": "unbound",
    "nginx": "nginx",
    "crowdsec": "crowdsec",
    "wg0": "wg-quick@wg0",
    "networkd": "systemd-networkd",
    "unattended": "unattended-upgrades",
}

LOG_PRIORITIES = {"err", "warning", "notice", "info", "debug"}


def _tail_file(path, lines):
    try:
        proc = subprocess.run(["tail", "-n", str(lines), path], capture_output=True, text=True, timeout=10)
        return proc.stdout
    except Exception:
        return ""


def tail_log(source, lines, priority):
    if not isinstance(source, str) or not source:
        raise ValueError("Invalid log source")
    if not isinstance(lines, int) or lines < 1:
        lines = 200
    lines = min(lines, 5000)
    if priority and priority not in LOG_PRIORITIES:
        priority = ""

    if source == "syslog":
        path = "/var/log/syslog"
        if not os.path.exists(path):
            path = "/var/log/messages"
        out = _tail_file(path, lines)
    elif source == "dmesg":
        proc = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=10)
        out = "\n".join(proc.stdout.splitlines()[-lines:])
    else:
        args = ["journalctl", "--no-pager"]
        unit = LOG_UNITS.get(source)
        if unit:
            args += ["-u", unit]
        if priority:
            args += ["-p", priority]
        args += ["-n", str(lines)]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=25)
        out = (proc.stdout or proc.stderr or "").strip()

    n = len(out.splitlines()) if out else 0
    return {"ok": True, "source": source, "lines": n, "content": out}


# A client that gives up before the answer is written (Home Assistant's 15 s
# timeout, a closed browser tab, nginx dropping the upstream) surfaces as a
# write error. That is not a server fault: one short line per path per
# CLIENT_ABORT_LOG_INTERVAL instead of socketserver's full traceback.
CLIENT_ABORT_ERRORS = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)
CLIENT_ABORT_LOG_INTERVAL = 600
_CLIENT_ABORT_LOG = {}   # path -> [last logged at, aborts since then]
_CLIENT_ABORT_LOCK = threading.Lock()


def _note_client_abort(method, path, exc):
    now = time.time()
    with _CLIENT_ABORT_LOCK:
        if len(_CLIENT_ABORT_LOG) > 256:
            _CLIENT_ABORT_LOG.clear()
        ent = _CLIENT_ABORT_LOG.setdefault(path, [0.0, 0])
        ent[1] += 1
        if now - ent[0] < CLIENT_ABORT_LOG_INTERVAL:
            return False
        count, ent[0], ent[1] = ent[1], now, 0
    print("[api] client closed the connection before the answer to %s %s was sent (%s)%s" % (
        method, path, type(exc).__name__,
        "; %d times since the last note" % count if count > 1 else ""), flush=True)
    return True


# ── GET routes (2.7: the former if/elif chain of Handler.do_GET, same order) ──
# Each route_get_* is that branch's body, unchanged: `self` is the Handler, `path` the request
# path without the query, `identity` the session. GET_ROUTES is matched in order, first match
# wins (like elif): a str is `path ==`, a tuple `path in`, a function is called with the path.


def route_get_leases(self, path, identity):
    self._send(200, build_leases())


def route_get_status(self, path, identity):
    self._send(200, build_status())


def route_get_dns(self, path, identity):
    self._send(200, build_dns())


def route_get_domains(self, path, identity):
    self._send(200, build_domains())


def route_get_firewall(self, path, identity):
    self._send(200, _fw.build_firewall())


def route_get_firewall_interfaces(self, path, identity):
    self._send(200, build_interfaces())


def route_get_firewall_managed(self, path, identity):
    code, res = _fw.fw_managed_view(_client_key(self))
    self._send(code, res)


def route_get_firewall_findings(self, path, identity):
    code, res = _fw.fw_findings_view(path.rsplit("/", 1)[-1], _client_key(self))
    self._send(code, res)


def route_get_firewall_hits(self, path, identity):
    code, res = _fw.fw_hits_view()
    self._send(code, res)


def route_get_firewall_disabled(self, path, identity):
    code, res = _fw.fw_disabled_view()
    self._send(code, res)


def route_get_firewall_plan(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    code, res = _fw.fw_plan_view({k: v[0] for k, v in qs.items()}, _client_key(self))
    self._send(code, res)


def route_get_firewall_snapshots_prefix(self, path, identity):
    code, res = _fw.fw_snapshot_get(path, identity, _client_key(self))
    if isinstance(res, tuple) and res and res[0] == "__bytes__":
        self._send_bytes(res[1], res[2])
    else:
        self._send(code, res)


def route_get_security(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    try:
        win = _sec.security_window(qs)
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
        return
    mon = _sec.get_security_monitor()
    if win:
        self._send(200, mon.window_events(*win))
    else:
        snap = mon.snapshot()
        _com.add_community_severity(snap["by_ip"])
        try:
            snap["autoban"] = _ab.get_autoban().status()
        except Exception as exc:
            snap["autoban"] = {"error": str(exc)[:200]}
        self._send(200, snap)


def route_get_security_hits(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    self._send(200, _sec.security_hits_view((qs.get("range") or ["live"])[0]))


def route_get_traffic_monitor(self, path, identity):
    self._send(200, build_traffic_monitor())


def route_get_ai_chat_models(self, path, identity):
    self._send(200, _ai.llm_model_list())


def route_get_security_ai_models(self, path, identity):
    self._send(200, _ai.llm_model_list())


def route_get_security_ai_config(self, path, identity):
    self._send(200, _ai.get_llm_conf())


def route_get_security_ai_summary(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    model = (qs.get("model") or [None])[0]
    self._send(200, _ai.ai_security_summary(model))


def route_get_security_suricata(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    try:
        win = _sec.security_window(qs)
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
        return
    self._send(200, _ids.build_suricata(win))


def route_get_security_suricata_suppress(self, path, identity):
    self._send(*_ids.build_suricata_suppress())


def route_get_security_zeek(self, path, identity):
    self._send(200, _ids.build_zeek())


def route_get_security_zeek_quic(self, path, identity):
    self._send(200, _ids.build_zeek_quic())


def route_get_security_aide(self, path, identity):
    self._send(200, _aide.build_aide())


def route_get_security_honeypot(self, path, identity):
    self._send(200, _dec.build_honeypot())


def route_get_security_deception(self, path, identity):
    self._send(200, {"ok": True, "bans_24h": _dec.deception_bans_24h()})


def route_get_security_canary(self, path, identity):
    self._send(200, _dec.build_canary())


def route_get_security_canary_install(self, path, identity):
    # admin only (ADMIN_GET_PREFIXES): the job's output tail names paths and the WAN address
    self._send(200, _dec.canary_install_status())


def route_get_security_tripwire(self, path, identity):
    self._send(200, _tw.tripwire_status())


def route_get_security_tripwire_history(self, path, identity):
    try:
        self._send(200, _tw.tripwire_history(
            urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_get_security_tripwire_recovery(self, path, identity):
    try:
        self._send(200, self._tripwire_recovery_preview(identity))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)[:200]})


def route_get_agent_models(self, path, identity):
    try:
        if self._agent_is_v2():
            self._send(200, self._agent_models_view())
            return
        data = self._agent_call("GET", "/config/providers", timeout=10)
        models = []
        for p in (data.get("providers") or []):
            pid = p.get("id")
            for mid in (p.get("models") or {}):
                models.append({
                    "id": pid + "/" + mid,
                    "provider": pid,
                    "model": mid,
                    "name": ((p.get("models") or {}).get(mid) or {}).get("name") or mid,
                })
        configured = ""
        try:
            conf = self._agent_call("GET", "/config", timeout=10)
            configured = conf.get("model") or ""
        except Exception:
            pass
        self._send(200, {"ok": True, "models": models,
                         "default": _agp._agent_redact(data.get("default") or {}),
                         "configured": configured})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_get_agent_providers_prefix(self, path, identity):
    try:
        if not self._agent_is_v2():
            self._send(501, {"ok": False, "error": "Provider management needs the opencode 2.x agent"})
            return
        code, res = self._agent_providers_get(path)
        self._send(code, res)
    except Exception as exc:
        self._send(502, {"ok": False, "error": str(exc)[:500]})


def route_get_agent_status(self, path, identity):
    try:
        health = self._agent_call("GET", "/global/health", timeout=5)
        self._send(200, {"ok": True, "installed": True, "server": health})
    except Exception as exc:
        self._send(200, self._agent_error(exc))


def route_get_agent_session(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
    session_id = (qs.get("id") or [None])[0]
    try:
        if session_id:
            data = self._agent_call("GET", "/session/" + urllib.parse.quote(session_id))
        else:
            data = self._agent_call("GET", "/session")
        self._send(200, data)
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_get_agent_permission(self, path, identity):
    try:
        data = self._agent_call("GET", "/permission")
        self._send(200, data)
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_get_agent_question(self, path, identity):
    # The dashboard POLLS this with GET (its only route lived in
    # do_POST, so the poll 404'd forever and question recovery
    # silently never worked - cards rendered from SSE alone).
    try:
        data = self._agent_call("GET", "/question")
        self._send(200, data)
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_get_agent_config(self, path, identity):
    # boot info for the terminal UI: version, cwd, vcs, config
    out = {"ok": True, "version": "", "directory": "",
           "vcs": None, "config": {}, "error": ""}
    try:
        health = self._agent_call("GET", "/global/health", timeout=5)
        out["version"] = (health or {}).get("version") or ""
    except Exception as exc:
        out["error"] = str(exc)
    try:
        out["config"] = _agp._agent_redact(self._agent_call("GET", "/config", timeout=10) or {})
    except Exception:
        pass
    try:
        out["directory"] = (self._agent_call("GET", "/path", timeout=10) or {}).get("directory") or ""
    except Exception:
        pass
    try:
        out["vcs"] = self._agent_call("GET", "/vcs", timeout=10)
    except Exception:
        out["vcs"] = None
    self._send(200, out)


def route_get_agent_session_messages(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    session_id = (qs.get("id") or [None])[0]
    if not session_id:
        self._send(400, {"ok": False, "error": "id required"})
        return
    try:
        data = self._agent_call(
            "GET", "/session/" + urllib.parse.quote(session_id) + "/message")
        self._send(200, {"ok": True, "messages": data if isinstance(data, list) else []})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_get_agent_find_file(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    query = (qs.get("q") or [""])[0]
    if not query:
        self._send(200, {"ok": True, "files": []})
        return
    try:
        data = self._agent_call(
            "GET", "/find/file?" + urllib.parse.urlencode({"query": query, "limit": "12"}), timeout=10)
        files = data if isinstance(data, list) else []
        self._send(200, {"ok": True, "files": files[:12]})
    except Exception as exc:
        self._send(200, {"ok": False, "files": [], **self._agent_error(exc)})


def route_get_wireguard(self, path, identity):
    self._send(200, _wgm.build_wireguard())


def route_get_crowdsec(self, path, identity):
    self._send(200, _crowd.build_crowdsec())


def route_get_crowdsec_summary(self, path, identity):
    self._send(200, _crowd.build_crowdsec_summary())


def route_get_integration_summary(self, path, identity):
    self._send(200, build_integration_summary())


def route_get_devices_findings_recent(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    self._send(*_devm.build_devices_findings_recent((qs.get("limit") or [""])[0],
                                              (qs.get("silenced") or [""])[0] == "1"))


def route_get_devices(self, path, identity):
    self._send(*_devm.devices_get(path, identity))


def route_get_crowdsec_blocklist(self, path, identity):
    self._send(200, _crowd.build_custom_blocklist())


def route_get_crowdsec_ban_state(self, path, identity):
    self._send(200, _crowd.build_crowdsec_ban_state())


def route_get_crowdsec_allowlists(self, path, identity):
    code, res = _crowd.build_allowlists()
    self._send(code, res)


def route_get_plugins(self, path, identity):
    self._send(200, _ph.list_plugins())


def route_get_plugins_available(self, path, identity):
    # NOTE: GET route (the dashboard fetches this); the twin
    # registration lives in do_POST next to install_plugin_from_github
    # - registering it there only made it 404 here (the generic
    # /api/plugins/ pattern swallowed it). Keep this one canonical.
    try:
        catalog = _ph.build_plugin_catalog()
        installed = {}
        for p in ((_ph.list_plugins() or {}).get("plugins") or []):
            if p.get("id"):
                installed[p["id"]] = str(p.get("version") or "")
        for entry in (catalog.get("plugins") or []):
            pid = entry.get("id")
            entry["installed"] = pid in installed
            if entry["installed"] and installed[pid]:
                # semver-ish: "Update" when the catalog version
                # is newer than what's on the box
                try:
                    def vt(v):
                        return [int(x) for x in str(v).split(".")]
                    entry["update"] = vt(entry.get("version") or "0") > vt(installed[pid])
                except (ValueError, TypeError):
                    entry["update"] = str(entry.get("version") or "") != installed[pid]
            else:
                entry["update"] = False
        self._send(200, catalog)
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_plugins_prefix(self, path, identity):
    rest = path[len("/api/plugins/"):]
    parts = rest.split("/")
    pid = parts[0]
    try:
        if len(parts) >= 3 and parts[1] == "asset":
            rel = urllib.parse.unquote("/".join(parts[2:]))
            self._send_asset(_ph.plugin_asset_path(pid, rel))
        elif len(parts) == 2 and parts[1] == "config":
            self._send(200, _ph._plugin_config_public(pid))
        else:
            self._send(404, {"ok": False, "error": "plugin route not found"})
    except FileNotFoundError:
        self._send(404, {"ok": False, "error": "plugin asset not found"})
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_incidents(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    self._send(200, _alg.build_incidents((qs.get("limit") or ["120"])[0]))


def route_get_incidents_history(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    try:
        self._send(*_alg.build_alert_history({k: v[0] for k, v in qs.items() if v}, identity))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_alerts_config(self, path, identity):
    self._send(200, {"ok": True, "config": _alg._load_alert_config()})


def route_get_ddns(self, path, identity):
    self._send(*ddns_get())


def route_get_incidents_types(self, path, identity):
    try:
        self._send(*_alg.build_alert_types(identity))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_crowdsec_community_bans(self, path, identity):
    self._send(200, _com.build_community_bans())


def route_get_crowdsec_reporting_status(self, path, identity):
    self._send(200, _com.community_reporting_status())


def route_get_https_status(self, path, identity):
    self._send(200, https_status())


def route_get_https_ca_crt(self, path, identity):
    try:
        m = _https_mod()
        ca = m.Env().p("ca.crt")
    except Exception:
        ca = ""
    if ca and os.path.isfile(ca):
        self._send_file(ca, "tuxwall-ca.crt", "application/x-x509-ca-cert")
    else:
        self._send(404, {"ok": False, "error": "No TuxWall CA certificate yet"})


def route_get_community_settings(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    try:
        self._send(200, _com.community_settings_view(
            force_status=(qs.get("refresh") or [""])[0] == "1"))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)[:200]})


def route_get_bandwidth(self, path, identity):
    self._send(200, _bwm.build_bandwidth())


def route_get_bandwidth_history(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    self._send(200, _bwm.bandwidth_history((qs.get("range") or ["24h"])[0]))


def route_get_bandwidth_top(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    self._send(200, _bwm.bandwidth_top((qs.get("range") or ["now"])[0], (qs.get("dir") or ["down"])[0], identity))


def route_get_blocklists(self, path, identity):
    self._send(200, _dnsf.build_blocklists())


def route_get_blocklists_activity(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)

    def num(name):
        try:
            v = float((qs.get(name) or [""])[0])
            return v if v == v and abs(v) < 1e11 else None
        except ValueError:
            return None
    self._send(200, _dnsa.activity_view((qs.get("range") or ["24h"])[0], num("from"), num("to")))


def route_get_blocklists_catalog(self, path, identity):
    self._send(200, _dnsf.build_blocklist_catalog())


def route_get_rpz(self, path, identity):
    self._send(200, _dnsf.build_rpz())


def route_get_system(self, path, identity):
    self._send(200, build_system())


def route_get_system_fastfetch(self, path, identity):
    self._send(200, build_fastfetch())


def route_get_system_services(self, path, identity):
    try:
        self._send(200, list_system_services())
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_latency_history(self, path, identity):
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        hours = min(48.0, max(0.25, float(qs.get("hours", ["24"])[0])))
    except ValueError:
        hours = 24.0
    self._send(200, {"ok": True, "hours": hours, "series": _mon.get_latency_monitor().history_series(hours=hours)})


def route_get_insights_history(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
    self._send(200, _mon.get_insights_history().series(qs.get("range", ["1h"])[0]))


def route_get_baselines(self, path, identity):
    self._send(200, load_baselines())


def route_get_sqm(self, path, identity):
    try:
        self._send(200, sqm_status())
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_sqm_speedtest_status(self, path, identity):
    self._send(200, sqm_speedtest_status())


def route_get_sqm_history(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    self._send(200, sqm_history((qs.get("range") or ["live"])[0]))


def route_get_sqm_tests(self, path, identity):
    self._send(200, sqm_tests_view())


def route_get_dhcp_subnets(self, path, identity):
    try:
        self._send(200, list_dhcp_subnets())
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_legacy_backup_paths(self, path, identity):
    self._send(410, LEGACY_BACKUP_GONE)


def route_get_backups_system(self, path, identity):
    self._send(200, system_backup_status())


def route_get_backups_system_items(self, path, identity):
    try:
        self._send(200, system_backup_items())
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_backups_system_preview(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    try:
        self._send(200, preview_system_restore((qs.get("name") or [""])[0],
                                               (qs.get("file") or [""])[0]))
    except Exception as exc:
        if _bk is not None and isinstance(exc, _bk.Refused):
            self._send(exc.status, exc.payload)
        elif isinstance(exc, ValueError):
            self._send(400, {"ok": False, "error": str(exc)})
        else:
            self._send(500, {"ok": False, "error": str(exc)})


def route_get_backups_system_audit(self, path, identity):
    self._send(200, {"ok": True, "entries": _bk.audit_tail("", 100) if _bk else []})


def route_get_backups_system_usb(self, path, identity):
    if _bk is None:
        self._send(500, {"ok": False, "error": "Backup module unavailable"})
    else:
        self._send(200, dict(_usb_status(force=True), ok=True))


def route_get_backups_system_contents(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    name = (qs.get("name") or [None])[0] or ""
    try:
        self._send(200, system_backup_contents(name))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_backups_system_file(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    name = (qs.get("name") or [None])[0] or ""
    member = (qs.get("file") or [None])[0] or ""
    try:
        mname, data = download_system_backup_member(name, member)
        fname = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(mname)) or "file"
        self._send_bytes(data, fname, "application/octet-stream")
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_backups_system_download(self, path, identity):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    name = (qs.get("name") or [None])[0] or ""
    base = os.path.basename(name)
    if not (SYSTEM_BACKUP_RE.match(base) or SANITIZED_RE.match(base)
            or UPLOADED_RE.match(base)):
        self._send(400, {"ok": False, "error": "Invalid system backup name"})
        return
    fpath = os.path.join(SYSTEM_BACKUP_DIR, base)
    if not os.path.isfile(fpath):
        self._send(404, {"ok": False, "error": "System backup not found"})
        return
    # Everything that leaves the box is encrypted once a passphrase is
    # set (sanitized exports are meant for sharing and stay plain).
    pw = _bk.read_passphrase() if (_bk is not None and not SANITIZED_RE.match(base)) else None
    if not pw:
        self._send_file(fpath, base)
        return
    tmp = None
    try:
        integ = _bk.check_integrity("", base, fpath)
        if integ["status"] == "damaged":
            self._send(409, {"ok": False, "error": "This backup is damaged (%s); not downloaded"
                                                   % _bk.integrity_summary(integ)})
            return
        tmp = _bk.encrypted_copy("", fpath, pw)
        _bk.audit("", "download", who=(identity or {}).get("username", ""), client=_client_key(self),
                  archive=base, encrypted=True)
        self._send_file(tmp, base + ".gpg", content_type="application/pgp-encrypted",
                        extra_headers={"X-Backup-SHA256": integ.get("sha256") or ""})
    except Exception as exc:
        print("[backup] encrypted download failed: %r" % exc, flush=True)
        self._send(500, {"ok": False, "error": "Encrypting the download failed: %s" % exc})
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def route_get_reservations(self, path, identity):
    self._send(200, build_reservations())


def route_get_portforward(self, path, identity):
    self._send(200, build_portforward())


def route_get_dmz(self, path, identity):
    self._send(200, build_dmz())


def route_get_vlans(self, path, identity):
    self._send(200, build_vlans())


def route_get_interfaces(self, path, identity):
    self._send(*interfaces_get(path, self.path))


def route_get_wan_failover(self, path, identity):
    """GET /api/wan/failover: the backup line and the failover monitor's state (viewer-readable,
    the same block as GET /api/interfaces "failover"; who started a test only for admins)."""
    if _wfo is None:
        self._send(503, {"ok": False, "error": "WAN failover module is not installed"})
        return
    self._send(200, _wfo.view(admin=_is_admin(identity)))


def route_get_interfaces_ipv6_takeover(self, path, identity):
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    self._send(*ipv6_takeover_api("job" if (q.get("job") or [""])[0] == "1" else None, {}, identity))


def route_get_system_updates(self, path, identity):
    self._send(200, updates_snapshot())


def route_get_logs_services(self, path, identity):
    self._send(200, {"ok": True, "sources": LOG_SOURCES})


def route_get_logs_tail(self, path, identity):
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
    source = (query.get("source") or ["system"])[0]
    try:
        lines = int((query.get("lines") or ["200"])[0])
    except ValueError:
        lines = 200
    priority = (query.get("priority") or [""])[0]
    try:
        self._send(200, tail_log(source, lines, priority))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_system_kea_config(self, path, identity):
    kind = "kea" if path.endswith("kea-config") else "unbound"
    try:
        self._send(200, {"ok": True, **read_config(kind)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_system_dhcp_form(self, path, identity):
    try:
        self._send(200, get_dhcp_form())
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_system_unbound_form(self, path, identity):
    try:
        self._send(200, get_unbound_form())
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_get_themes(self, path, identity):
    self._send(200, list_themes())


def route_get_health(self, path, identity):
    self._send(200, {"ok": True})


GET_ROUTES = (
    ("/api/leases", route_get_leases),
    ("/api/status", route_get_status),
    ("/api/dns", route_get_dns),
    ("/api/domains", route_get_domains),
    ("/api/firewall", route_get_firewall),
    ("/api/firewall/interfaces", route_get_firewall_interfaces),
    ("/api/firewall/managed", route_get_firewall_managed),
    (("/api/firewall/findings", "/api/firewall/suggestions"), route_get_firewall_findings),
    ("/api/firewall/hits", route_get_firewall_hits),
    ("/api/firewall/disabled", route_get_firewall_disabled),
    ("/api/firewall/plan", route_get_firewall_plan),
    (lambda path: path.startswith("/api/firewall/snapshots"), route_get_firewall_snapshots_prefix),
    ("/api/security", route_get_security),
    ("/api/security/hits", route_get_security_hits),
    ("/api/traffic-monitor", route_get_traffic_monitor),
    ("/api/ai/chat/models", route_get_ai_chat_models),
    ("/api/security/ai-models", route_get_security_ai_models),
    ("/api/security/ai-config", route_get_security_ai_config),
    ("/api/security/ai-summary", route_get_security_ai_summary),
    ("/api/security/suricata", route_get_security_suricata),
    ("/api/security/suricata/suppress", route_get_security_suricata_suppress),
    ("/api/security/zeek", route_get_security_zeek),
    ("/api/security/zeek/quic", route_get_security_zeek_quic),
    ("/api/security/aide", route_get_security_aide),
    ("/api/security/honeypot", route_get_security_honeypot),
    ("/api/security/deception", route_get_security_deception),
    ("/api/security/canary", route_get_security_canary),
    ("/api/security/canary/install", route_get_security_canary_install),
    ("/api/security/tripwire", route_get_security_tripwire),
    ("/api/security/tripwire/history", route_get_security_tripwire_history),
    ("/api/security/tripwire/recovery", route_get_security_tripwire_recovery),
    ("/api/agent/models", route_get_agent_models),
    (lambda path: path.startswith("/api/agent/providers"), route_get_agent_providers_prefix),
    ("/api/agent/status", route_get_agent_status),
    ("/api/agent/session", route_get_agent_session),
    ("/api/agent/permission", route_get_agent_permission),
    ("/api/agent/question", route_get_agent_question),
    ("/api/agent/config", route_get_agent_config),
    ("/api/agent/session/messages", route_get_agent_session_messages),
    ("/api/agent/find/file", route_get_agent_find_file),
    ("/api/wireguard", route_get_wireguard),
    ("/api/crowdsec", route_get_crowdsec),
    ("/api/crowdsec/summary", route_get_crowdsec_summary),
    ("/api/integration/summary", route_get_integration_summary),
    ("/api/devices/findings/recent", route_get_devices_findings_recent),
    (lambda path: path in ("/api/devices", "/api/devices/summary", "/api/devices/feeds", "/api/devices/indicators",
             "/api/devices/alerts", "/api/devices/silence", "/api/devices/detectors")
             or re.match(r"^/api/devices/([mwi][0-9a-f]{12,16})$", path), route_get_devices),
    ("/api/crowdsec/blocklist", route_get_crowdsec_blocklist),
    ("/api/crowdsec/ban-state", route_get_crowdsec_ban_state),
    ("/api/crowdsec/allowlists", route_get_crowdsec_allowlists),
    ("/api/plugins", route_get_plugins),
    ("/api/plugins/available", route_get_plugins_available),
    (lambda path: path.startswith("/api/plugins/"), route_get_plugins_prefix),
    ("/api/incidents", route_get_incidents),
    ("/api/incidents/history", route_get_incidents_history),
    ("/api/alerts/config", route_get_alerts_config),
    ("/api/ddns", route_get_ddns),
    ("/api/incidents/types", route_get_incidents_types),
    ("/api/crowdsec/community-bans", route_get_crowdsec_community_bans),
    ("/api/crowdsec/reporting/status", route_get_crowdsec_reporting_status),
    ("/api/https/status", route_get_https_status),
    ("/api/https/ca.crt", route_get_https_ca_crt),
    ("/api/community/settings", route_get_community_settings),
    ("/api/bandwidth", route_get_bandwidth),
    ("/api/bandwidth/history", route_get_bandwidth_history),
    ("/api/bandwidth/top", route_get_bandwidth_top),
    ("/api/blocklists", route_get_blocklists),
    ("/api/blocklists/catalog", route_get_blocklists_catalog),
    ("/api/blocklists/activity", route_get_blocklists_activity),
    ("/api/rpz", route_get_rpz),
    ("/api/system", route_get_system),
    ("/api/system/fastfetch", route_get_system_fastfetch),
    ("/api/system/services", route_get_system_services),
    ("/api/latency/history", route_get_latency_history),
    ("/api/insights/history", route_get_insights_history),
    ("/api/baselines", route_get_baselines),
    ("/api/sqm", route_get_sqm),
    ("/api/sqm/speedtest/status", route_get_sqm_speedtest_status),
    ("/api/sqm/history", route_get_sqm_history),
    ("/api/sqm/tests", route_get_sqm_tests),
    ("/api/dhcp/subnets", route_get_dhcp_subnets),
    (lambda path: path in LEGACY_BACKUP_PATHS, route_get_legacy_backup_paths),
    ("/api/backups/system", route_get_backups_system),
    ("/api/backups/system/items", route_get_backups_system_items),
    ("/api/backups/system/preview", route_get_backups_system_preview),
    ("/api/backups/system/audit", route_get_backups_system_audit),
    ("/api/backups/system/usb", route_get_backups_system_usb),
    ("/api/backups/system/contents", route_get_backups_system_contents),
    ("/api/backups/system/file", route_get_backups_system_file),
    ("/api/backups/system/download", route_get_backups_system_download),
    ("/api/reservations", route_get_reservations),
    ("/api/portforward", route_get_portforward),
    ("/api/dmz", route_get_dmz),
    ("/api/vlans", route_get_vlans),
    (("/api/interfaces", "/api/interfaces/policy", "/api/interfaces/vlans"), route_get_interfaces),
    ("/api/interfaces/ipv6-takeover", route_get_interfaces_ipv6_takeover),
    ("/api/wan/failover", route_get_wan_failover),
    ("/api/system/updates", route_get_system_updates),
    ("/api/logs/services", route_get_logs_services),
    ("/api/logs/tail", route_get_logs_tail),
    (("/api/system/kea-config", "/api/system/unbound-config"), route_get_system_kea_config),
    ("/api/system/dhcp-form", route_get_system_dhcp_form),
    ("/api/system/unbound-form", route_get_system_unbound_form),
    ("/api/themes", route_get_themes),
    ("/health", route_get_health),
)


def _route_match(match, path):
    if isinstance(match, str):
        return path == match
    if isinstance(match, tuple):
        return path in match
    return match(path)



# ── POST routes (2.7: the former if/elif chain of Handler.do_POST, same order) ──
# Each route_post_* is that branch's body, unchanged: `self` is the Handler, `path` the request
# path without the query, `identity` the session, `body`/`raw` the parsed / raw request body. POST_ROUTES is matched in order, first match
# wins (like elif): a str is `path ==`, a tuple `path in`, a function is called with the path.


def route_post_blocklists_add(self, path, identity, body, raw):
    url = (body.get("url") or "").strip()
    if not _dnsf.valid_blocklist_url(url):
        self._send(400, {"ok": False, "error": "Invalid URL"})
        return
    sources = _dnsf.ensure_blocklist_config()
    if any(s.get("url") == url for s in sources):
        self._send(409, {"ok": False, "error": "List already added"})
        return
    sources.append({
        "url": url,
        "enabled": True,
        "added_at": time.time(),
        "last_status": None,
        "last_error": None,
        "last_updated": None,
        "domains": 0,
    })
    _dnsf.save_blocklists(sources)
    self._send(200, _dnsf.build_blocklists())


def route_post_blocklists_remove(self, path, identity, body, raw):
    url = (body.get("url") or "").strip()
    sources = _dnsf.ensure_blocklist_config()
    sources = [s for s in sources if s.get("url") != url]
    _dnsf.save_blocklists(sources)
    self._send(200, _dnsf.build_blocklists())


def route_post_blocklists_toggle(self, path, identity, body, raw):
    url = (body.get("url") or "").strip()
    sources = _dnsf.ensure_blocklist_config()
    for src in sources:
        if src.get("url") == url:
            src["enabled"] = not src.get("enabled", True)
    _dnsf.save_blocklists(sources)
    self._send(200, _dnsf.build_blocklists())


def route_post_leases_ban(self, path, identity, body, raw):
    ip = (body.get("ip") or "").strip()
    if not IPV4_RE.match(ip):
        self._send(400, {"ok": False, "error": "Invalid IP address"})
        return
    try:
        if _fw_edit is not None and _fw_guard is not None:
            _fw._fw_guard_run(lambda cur: _fw_edit.propose_insert(
                cur, None, "deny from %s to any" % ip, before=1)[0], _client_key(self), "ban %s" % ip)
            _fw._fw_autosnap("ban %s" % ip, identity)
        changed = _dnsf.ban_client(ip, body.get("hostname") or "", body.get("mac") or "")
    except _fw._FwRefused as exc:
        self._send(exc.status, exc.payload)
        return
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})
        return
    self._send(200, {"ok": True, "banned": True, "changed": changed})


def route_post_leases_unban(self, path, identity, body, raw):
    ip = (body.get("ip") or "").strip()
    if not IPV4_RE.match(ip):
        self._send(400, {"ok": False, "error": "Invalid IP address"})
        return
    try:
        changed = _dnsf.unban_client(ip)
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})
        return
    self._send(200, {"ok": True, "banned": False, "changed": changed})


def route_post_blocklists_whitelist_add(self, path, identity, body, raw):
    dom = _dnsf.valid_whitelist_domain(body.get("domain") or "")
    if not dom:
        self._send(400, {"ok": False, "error": "Invalid domain"})
        return
    whitelist = set(_dnsf.load_whitelist())
    whitelist = {w for w in whitelist if not w.endswith("." + dom)}
    if dom not in whitelist and not any(dom.endswith("." + w) for w in whitelist):
        whitelist.add(dom)
    _dnsf.save_whitelist(whitelist)
    self._send(200, _dnsf.build_blocklists())


def route_post_blocklists_whitelist_remove(self, path, identity, body, raw):
    dom = _dnsf.normalize_domain(body.get("domain") or "")
    if not dom:
        self._send(400, {"ok": False, "error": "Invalid domain"})
        return
    whitelist = set(_dnsf.load_whitelist())
    whitelist.discard(dom)
    _dnsf.save_whitelist(whitelist)
    self._send(200, _dnsf.build_blocklists())


def route_post_rpz_add(self, path, identity, body, raw):
    result = _dnsf.add_rpz_entry(
        body.get("domain") or "",
        (body.get("action") or "").strip(),
        body.get("target") or "",
        body.get("note") or "",
        (body.get("match") or "").strip() or None,
    )
    self._send(200 if result.get("ok") else 400, result)


def route_post_rpz_import(self, path, identity, body, raw):
    self._send(200, _dnsf.rpz_import(body.get("text") or ""))


def route_post_rpz_remove(self, path, identity, body, raw):
    result = _dnsf.remove_rpz_entry(body.get("domain") or "")
    self._send(200 if result.get("ok") else 400, result)


def route_post_rpz_apply(self, path, identity, body, raw):
    try:
        _dnsf.apply_rpz()
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})
        return
    self._send(200, {"ok": True, "message": "RPZ zone applied and Unbound reloaded"})


def route_post_rpz_feed_add(self, path, identity, body, raw):
    result = _dnsf.add_rpz_feed(body.get("url") or "", body.get("name") or "")
    self._send(200 if result.get("ok") else 400, result)


def route_post_rpz_feed_refresh(self, path, identity, body, raw):
    try:
        result = _dnsf.refresh_rpz_feeds()
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})
        return
    self._send(200, result)


def route_post_rpz_feed_remove(self, path, identity, body, raw):
    result = _dnsf.remove_rpz_feed(body.get("url") or "")
    self._send(200 if result.get("ok") else 400, result)


def route_post_rpz_feed_toggle(self, path, identity, body, raw):
    result = _dnsf.toggle_rpz_feed(body.get("url") or "")
    self._send(200 if result.get("ok") else 400, result)


def route_post_diagnose(self, path, identity, body, raw):
    self._send(200, build_diagnose(body.get("target", "")))


def route_post_blocklists_update(self, path, identity, body, raw):
    if _dnsf.BLOCKLIST_STATE["status"] == "updating":
        self._send(200, _dnsf.build_blocklists())
        return
    threading.Thread(target=_dnsf.run_blocklist_update, daemon=True).start()
    self._send(202, _dnsf.build_blocklists())


def route_post_wireguard_setup(self, path, identity, body, raw):
    try:
        self._send(200, _wgm.setup_wireguard(body))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_wireguard_peer_add(self, path, identity, body, raw):
    try:
        self._send(200, _wgm.add_wg_peer(body.get("name") or ""))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_wireguard_peer_remove(self, path, identity, body, raw):
    pk = (body.get("public_key") or "").strip()
    if not pk:
        self._send(400, {"ok": False, "error": "Missing public key"})
        return
    try:
        self._send(200, _wgm.remove_wg_peer(pk))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_wireguard_peer_rename(self, path, identity, body, raw):
    pk = (body.get("public_key") or "").strip()
    if not pk:
        self._send(400, {"ok": False, "error": "Missing public key"})
        return
    try:
        self._send(200, _wgm.rename_wg_peer(pk, body.get("name") or ""))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_wireguard_peer_config(self, path, identity, body, raw):
    pk = (body.get("public_key") or "").strip()
    if not pk:
        self._send(400, {"ok": False, "error": "Missing public key"})
        return
    try:
        self._send(200, _wgm.peer_config(pk))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_wireguard_start(self, path, identity, body, raw):
    try:
        _wgm.wg_interface_start()
        self._send(200, {"ok": True})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_system_services_action(self, path, identity, body, raw):
    try:
        self._send(200, service_action(body.get("unit") or "", body.get("action") or ""))
    except Exception as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_wireguard_stop(self, path, identity, body, raw):
    try:
        _wgm.wg_interface_stop()
        self._send(200, {"ok": True})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_firewall_allow(self, path, identity, body, raw):
    cip = _client_key(self)
    _fw._fw_autosnap(path.rsplit("/", 1)[-1], identity)
    try:
        if path == "/api/firewall/allow":
            res = _fw.add_firewall_rule(body.get("rule") or "", client_ip=cip)
        elif path == "/api/firewall/delete":
            res = _fw.delete_firewall_rule(body, client_ip=cip)
        elif path == "/api/firewall/move":
            spec = body if body.get("to") and body.get("action") and body.get("from") else None
            res = _fw.move_firewall_rule(body.get("number"), body.get("direction"),
                                     expected_spec=spec, client_ip=cip)
        elif path == "/api/firewall/enable":
            res = _fw.set_firewall_enabled(bool(body.get("enabled")))
        elif path == "/api/firewall/default":
            res = _fw.set_firewall_default(body.get("direction"), body.get("policy"), client_ip=cip)
        else:
            res = _fw.set_firewall_logging(body.get("level"))
        self._send(200, res)
    except _fw._FwRefused as exc:
        self._send(exc.status, exc.payload)
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_firewall_apply(self, path, identity, body, raw):
    code, res = _fw.fw_apply(body, identity, _client_key(self))
    self._send(code, res)


def route_post_firewall_confirm(self, path, identity, body, raw):
    cid = str(body.get("id") or "")
    if _fw_snap is not None:
        _fw_snap.confirmed(cid)
    try:
        self._send(200, _fw.confirm_fw_change(cid))
    except Exception as exc:
        self._send(409, {"ok": False, "error": str(exc)})


def route_post_firewall_reset(self, path, identity, body, raw):
    # Legacy Save/Restore baseline buttons: "save" now records a manual
    # snapshot (the Sep 1 /etc/tuxwall/fw-baseline is kept untouched);
    # "restore" goes through the guarded snapshot flow.
    action = (body.get("action") or "").lower()
    if action == "save":
        code, res = _fw.fw_snapshot_post("/api/firewall/snapshots",
                                     {"note": "Saved with the Rules tab button"},
                                     identity, _client_key(self))
        self._send(code, res)
    elif action == "restore":
        _fw._fw_autosnap("legacy restore", identity)
        code, res = _fw.fw_legacy_restore(identity, _client_key(self))
        self._send(code, res)
    else:
        self._send(400, {
            "ok": False,
            "error": "unknown action; use 'save' or 'restore'",
        })


def route_post_firewall_snapshots_prefix(self, path, identity, body, raw):
    code, res = _fw.fw_snapshot_post(path, body, identity, _client_key(self))
    self._send(code, res)


def route_post_crowdsec_ban(self, path, identity, body, raw):
    try:
        self._send(200, _crowd.ban_crowdsec_ip(body.get("ip"), body.get("duration")))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_community_settings(self, path, identity, body, raw):
    # same-origin was checked above when Origin/Referer is present;
    # this switch also refuses a POST that carries neither
    if not (self.headers.get("Origin") or self.headers.get("Referer")):
        self._send(403, {"ok": False, "error": "Origin header required"})
        return
    try:
        self._send(200, _com.community_settings_update(body, identity, _client_key(self)))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)[:200]})


def route_post_crowdsec_reporting_register(self, path, identity, body, raw):
    try:
        self._send(200, _com.community_reporting_register())
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_crowdsec_community_bans_auto(self, path, identity, body, raw):
    try:
        self._send(200, _com.set_community_auto(bool(body.get("enabled"))))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_crowdsec_unban(self, path, identity, body, raw):
    try:
        self._send(200, _crowd.unban_crowdsec_ip(body.get("ip")))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_crowdsec_allowlists_add(self, path, identity, body, raw):
    fn = {"add": _crowd.allowlist_add, "remove": _crowd.allowlist_remove,
          "create": _crowd.allowlist_create}[path.rsplit("/", 1)[1]]
    try:
        code, res = fn(body, identity, _client_key(self))
    except Exception as exc:
        print("[allowlist] %s failed: %r" % (path, exc), flush=True)
        code, res = 500, {"ok": False, "error": str(exc)[:200]}
    self._send(code, res)


def route_post_plugins_install(self, path, identity, body, raw):
    try:
        self._send(200, _ph.install_plugin_from_github(body, identity.get("username", "")))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_plugins_available(self, path, identity, body, raw):
    try:
        catalog = _ph.build_plugin_catalog()
        installed = {}
        for p in ((_ph.list_plugins() or {}).get("plugins") or []):
            if p.get("id"):
                installed[p["id"]] = str(p.get("version") or "")
        for entry in (catalog.get("plugins") or []):
            pid = entry.get("id")
            entry["installed"] = pid in installed
            if entry["installed"] and installed[pid]:
                # semver-ish: "Update" when the catalog version
                # is newer than what's on the box
                try:
                    def vt(v):
                        return [int(x) for x in str(v).split(".")]
                    entry["update"] = vt(entry.get("version") or "0") > vt(installed[pid])
                except (ValueError, TypeError):
                    entry["update"] = str(entry.get("version") or "") != installed[pid]
            else:
                entry["update"] = False
        self._send(200, catalog)
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_plugins_prefix(self, path, identity, body, raw):
    m = re.match(r"^/api/plugins/([a-z][a-z0-9-]{1,31})/(enable|config|action|uninstall|pin)$", path)
    if not m:
        self._send(404, {"ok": False, "error": "plugin route not found"})
        return
    pid, action = m.group(1), m.group(2)
    try:
        if action == "enable":
            res = _ph._plugin_save_config(pid, {"enabled": bool(body.get("enabled"))})
            if body.get("enabled") and os.geteuid() == 0:
                try:
                    _ph._plugin_account(pid)       # its own account now, not at the first run
                except ValueError as exc:
                    res["warning"] = str(exc)
            self._send(200, res)
        elif action == "config":
            self._send(200, _ph._plugin_save_config(pid, body))
        elif action == "uninstall":
            self._send(200, _ph.uninstall_plugin(pid))
        elif action == "pin":
            self._send(200, _ph.plugin_repin(pid, body, identity.get("username", "")))
        else:
            result = _ph.plugin_action(pid, body.get("action") or "", body.get("payload") or {})
            self._send(200, result)
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_incidents_ack(self, path, identity, body, raw):
    try:
        self._send(200, _alg._ack_incident(body.get("id"), identity.get("username", "")))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_incidents_ack_all(self, path, identity, body, raw):
    self._send(200, _alg._ack_incidents(all_active=True, user=identity.get("username", "")))


def route_post_incidents_dismiss(self, path, identity, body, raw):
    try:
        self._send(200, _alg._dismiss_incident(body.get("id")))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_incidents_silence(self, path, identity, body, raw):
    try:
        self._send(*_alg.silence_incident(body, identity))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_alerts_config(self, path, identity, body, raw):
    try:
        self._send(200, _alg.save_alert_config(body))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_alerts_test(self, path, identity, body, raw):
    self._send(200, _alg.test_alert_config())


def route_post_ddns_save(self, path, identity, body, raw):
    self._send(*ddns_save(body, identity))


def route_post_ddns_delete(self, path, identity, body, raw):
    self._send(*ddns_delete(body, identity))


def route_post_ddns_update(self, path, identity, body, raw):
    self._send(*ddns_update_now(body, identity))


def route_post_alerts_types(self, path, identity, body, raw):
    try:
        self._send(*_alg.save_alert_types(body, identity))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_crowdsec_blocklist_add(self, path, identity, body, raw):
    try:
        self._send(200, _crowd.add_custom_blocklist_entry(body.get("entry")))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_crowdsec_blocklist_remove(self, path, identity, body, raw):
    try:
        self._send(200, _crowd.remove_custom_blocklist_entry(body.get("entry")))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_security_canary_config(self, path, identity, body, raw):
    result = _dec.set_canary_enabled(bool(body.get("enabled")))
    self._send(200 if result.get("ok") else 400, result)


def route_post_security_canary_install(self, path, identity, body, raw):
    # Install canaries (admin + same Origin, the POST default): runs the shipped
    # deploy-opencanary.sh as root in a transient unit; the body only confirms
    who = (identity or {}).get("username") or "?"
    try:
        code, result = _dec.canary_install_post(body, who)
    except Exception as exc:
        code, result = 500, {"ok": False, "error": str(exc)[:200]}
    self._send(code, result)


def route_post_security_canary_libs_check(self, path, identity, body, raw):
    who = (identity or {}).get("username") or "?"
    try:
        if path.endswith("/check"):
            code, result = _dec.canary_libs_check_post(who)
        else:
            code, result = _dec.canary_libs_update_post(body, who)
    except Exception as exc:
        code, result = 500, {"ok": False, "error": str(exc)}
    self._send(code, result)


def route_post_security_tripwire_config(self, path, identity, body, raw):
    # errors used to escape the handler (dropped connection, so the
    # dashboard never showed "Password is incorrect")
    try:
        if path.endswith("/recovery/start"):
            self._send(200, self._tripwire_recovery_start(body, identity,
                                                          _client_key(self)))
        elif path.endswith("/recovery/extend"):
            self._send(200, _tw.tripwire_recovery_extend(body, identity, _client_key(self)))
        elif path.endswith("/recovery/end"):
            self._send(200, _tw.tripwire_recovery_end(identity, _client_key(self)))
        elif path.endswith("/recovery/brief"):
            self._send(200, dict(self._tripwire_brief(identity), ok=True))
        elif path.endswith("/config") and "mode" in body:
            self._send(200, _tw.tripwire_set_mode(body, identity, _client_key(self)))
        elif path.endswith("/config"):
            self._send(200, _tw.tripwire_configure(body, identity, _client_key(self)))
        elif path.endswith("/checks"):
            self._send(200, _tw.tripwire_configure(body, identity, _client_key(self),
                                               keys=("checks",)))
        elif path.endswith("/test"):
            self._send(200, _tw.tripwire_test(body))
        else:
            self._send(200, _tw.tripwire_resolve(body, identity, _client_key(self)))
    except _tw.TripwireConfirmRequired as exc:
        self._send(409, {"ok": False, "confirm_required": True, "error": str(exc)})
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except PermissionError as exc:
        self._send(403, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)[:200]})


def route_post_security_honeypot_config(self, path, identity, body, raw):
    self._send(200, _dec.set_honeypot_conf(body))


def route_post_security_autoban(self, path, identity, body, raw):
    self._send(*_ab.get_autoban().set_conf(body))


def route_post_security_suricata_suppress(self, path, identity, body, raw):
    self._send(*_ids.suricata_suppress_post(body, identity))


def route_post_security_aide_check(self, path, identity, body, raw):
    self._send(200, _aide.start_aide_run("check"))


def route_post_security_aide_update(self, path, identity, body, raw):
    self._send(200, _aide.start_aide_run("update"))


def route_post_domains_add(self, path, identity, body, raw):
    try:
        self._send(200, add_domain(body))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_domains_update(self, path, identity, body, raw):
    try:
        self._send(200, update_domain(body))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_domains_delete(self, path, identity, body, raw):
    try:
        self._send(200, delete_domain(body))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_domains_import(self, path, identity, body, raw):
    try:
        self._send(200, import_domain(body))
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_domains_import_all(self, path, identity, body, raw):
    try:
        self._send(200, import_all_domains())
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_legacy_backup_paths(self, path, identity, body, raw):
    self._send(410, LEGACY_BACKUP_GONE)


def route_post_backups_system_prefix(self, path, identity, body, raw):
    self._backup_post(path, body, raw, identity)


def route_post_system_kea_config(self, path, identity, body, raw):
    kind = "kea" if path.endswith("kea-config") else "unbound"
    try:
        self._send(200, {"ok": True, **write_config(kind, body.get("content") or "")})
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_system_dhcp_form(self, path, identity, body, raw):
    try:
        self._send(200, save_dhcp_form(body or {}))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_system_unbound_form(self, path, identity, body, raw):
    try:
        self._send(200, save_unbound_form(body or {}))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_agent_status(self, path, identity, body, raw):
    try:
        health = self._agent_call("GET", "/global/health", timeout=5)
        self._send(200, {"ok": True, "installed": True, "server": health})
    except Exception as exc:
        self._send(200, self._agent_error(exc))


def route_post_agent_session(self, path, identity, body, raw):
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
    session_id = (qs.get("id") or [None])[0]
    try:
        if session_id:
            data = self._agent_call("GET", "/session/" + urllib.parse.quote(session_id))
        else:
            data = self._agent_call("GET", "/session")
        self._send(200, data)
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_models(self, path, identity, body, raw):
    try:
        data = self._agent_call("GET", "/config/providers", timeout=10)
        models = []
        for p in (data.get("providers") or []):
            pid = p.get("id")
            for mid in (p.get("models") or {}):
                models.append({
                    "id": pid + "/" + mid,
                    "provider": pid,
                    "model": mid,
                    "name": ((p.get("models") or {}).get(mid) or {}).get("name") or mid,
                })
        configured = ""
        try:
            conf = self._agent_call("GET", "/config", timeout=10)
            configured = conf.get("model") or ""
        except Exception:
            pass
        self._send(200, {"ok": True, "models": models,
                         "default": _agp._agent_redact(data.get("default") or {}),
                         "configured": configured})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_providers_prefix(self, path, identity, body, raw):
    # key/provider management: admin-only via the default-deny gate
    # above (same rule as every /api/agent route); never logs bodies
    try:
        if not self._agent_is_v2():
            self._send(501, {"ok": False, "error": "Provider management needs the opencode 2.x agent"})
            return
        code, res = self._agent_providers_post(path, body)
        self._send(code, res)
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)[:400]})
    except _agp.AgentError as exc:
        self._send(502, {"ok": False, "error": self._agent_err_text(exc)})
    except Exception as exc:
        self._agent_log("provider admin {} failed: {}".format(path, type(exc).__name__))
        self._send(500, {"ok": False, "error": "Internal error ({})".format(type(exc).__name__)})
    finally:
        body = None


def route_post_agent_permission(self, path, identity, body, raw):
    try:
        data = self._agent_call("GET", "/permission")
        self._send(200, data)
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_question(self, path, identity, body, raw):
    try:
        data = self._agent_call("GET", "/question")
        self._send(200, data)
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_question_reply(self, path, identity, body, raw):
    request_id = (body.get("requestID") or "").strip()
    answers = body.get("answers")
    if not request_id or not isinstance(answers, list) or not answers:
        self._send(400, {"ok": False, "error": "requestID and answers required"})
        return
    try:
        data = self._agent_call(
            "POST",
            "/question/" + urllib.parse.quote(request_id) + "/reply",
            {"answers": answers},
        )
        self._send(200, data if isinstance(data, dict) else {"ok": True})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_question_reject(self, path, identity, body, raw):
    request_id = (body.get("requestID") or "").strip()
    if not request_id:
        self._send(400, {"ok": False, "error": "requestID required"})
        return
    try:
        data = self._agent_call(
            "POST",
            "/question/" + urllib.parse.quote(request_id) + "/reject",
        )
        self._send(200, data if isinstance(data, dict) else {"ok": True})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_new(self, path, identity, body, raw):
    try:
        data = self._agent_call("POST", "/session", {})
        if isinstance(data, dict):
            data = dict(data)
            data.setdefault("ok", True)
        self._send(200, data)
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_permission_reply(self, path, identity, body, raw):
    request_id = (body.get("requestID") or "").strip()
    reply = (body.get("reply") or body.get("response") or "").strip()
    if not request_id or reply not in ("once", "always", "reject"):
        self._send(400, {"ok": False, "error": "requestID and reply (once/always/reject) required"})
        return
    try:
        data = self._agent_call(
            "POST",
            "/permission/" + urllib.parse.quote(request_id) + "/reply",
            {"reply": reply},
        )
        self._send(200, data if isinstance(data, dict) else {"ok": True})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_message(self, path, identity, body, raw):
    session_id = (body.get("sessionID") or "").strip()
    text = (body.get("text") or "").strip()
    if not session_id or not text:
        self._send(400, {"ok": False, "error": "sessionID and text required"})
        return
    payload = {"parts": [{"type": "text", "text": text}]}
    model = (body.get("model") or "").strip()
    if model and "/" in model:
        provider_id, model_id = model.split("/", 1)
        payload["model"] = {"providerID": provider_id, "modelID": model_id}
    try:
        if model and self._agent_is_v2():
            try:
                self._agent_v2_apply_model(session_id, model)
            except _agp.AgentError as exc:
                self._send(400, {"ok": False,
                                 "error": "Could not switch to model {}: {}".format(
                                     model, self._agent_err_text(exc))})
                return
        # async fire-and-forget: the browser follows progress via
        # /api/agent/events (SSE) instead of waiting for this call
        self._agent_call(
            "POST",
            "/session/" + urllib.parse.quote(session_id) + "/prompt_async",
            payload,
            timeout=30,
        )
        self._send(200, {"ok": True, "async": True})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_shell(self, path, identity, body, raw):
    # "!command" passthrough: run a shell command inside the session
    session_id = (body.get("sessionID") or "").strip()
    command = (body.get("command") or "").strip()
    if not session_id or not command:
        self._send(400, {"ok": False, "error": "sessionID and command required"})
        return
    payload = {"agent": "build", "command": command}
    try:
        data = self._agent_call(
            "POST",
            "/session/" + urllib.parse.quote(session_id) + "/shell",
            payload, timeout=300)
        self._send(200, {"ok": True, "result": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_command(self, path, identity, body, raw):
    # execute an opencode slash command inside the session
    session_id = (body.get("sessionID") or "").strip()
    command = (body.get("command") or "").strip()
    if not session_id or not command:
        self._send(400, {"ok": False, "error": "sessionID and command required"})
        return
    payload = {"command": command}
    for key in ("arguments", "messageID", "agent"):
        if body.get(key):
            payload[key] = body[key]
    model = (body.get("model") or "").strip()
    if model and "/" in model:
        provider_id, model_id = model.split("/", 1)
        payload["model"] = {"providerID": provider_id, "modelID": model_id}
    try:
        if model and self._agent_is_v2():
            self._agent_v2_apply_model(session_id, model)
        data = self._agent_call(
            "POST",
            "/session/" + urllib.parse.quote(session_id) + "/command",
            payload, timeout=300)
        self._send(200, {"ok": True, "result": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_abort(self, path, identity, body, raw):
    session_id = (body.get("sessionID") or "").strip()
    if not session_id:
        self._send(400, {"ok": False, "error": "sessionID required"})
        return
    try:
        data = self._agent_call(
            "POST",
            "/session/" + urllib.parse.quote(session_id) + "/abort")
        self._send(200, {"ok": True, "result": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_revert(self, path, identity, body, raw):
    # /undo — revert the last (or given) message
    session_id = (body.get("sessionID") or "").strip()
    if not session_id:
        self._send(400, {"ok": False, "error": "sessionID required"})
        return
    payload = {}
    if body.get("messageID"):
        payload["messageID"] = body["messageID"]
    try:
        data = self._agent_call(
            "POST",
            "/session/" + urllib.parse.quote(session_id) + "/revert", payload)
        self._send(200, {"ok": True, "result": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_unrevert(self, path, identity, body, raw):
    # /redo — restore reverted messages
    session_id = (body.get("sessionID") or "").strip()
    if not session_id:
        self._send(400, {"ok": False, "error": "sessionID required"})
        return
    try:
        data = self._agent_call(
            "POST",
            "/session/" + urllib.parse.quote(session_id) + "/unrevert")
        self._send(200, {"ok": True, "result": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_summarize(self, path, identity, body, raw):
    # /compact
    session_id = (body.get("sessionID") or "").strip()
    if not session_id:
        self._send(400, {"ok": False, "error": "sessionID required"})
        return
    payload = {}
    model = (body.get("model") or "").strip()
    if model and "/" in model:
        provider_id, model_id = model.split("/", 1)
        payload = {"providerID": provider_id, "modelID": model_id}
    try:
        data = self._agent_call(
            "POST",
            "/session/" + urllib.parse.quote(session_id) + "/summarize", payload,
            timeout=300)
        self._send(200, {"ok": True, "result": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_share(self, path, identity, body, raw):
    session_id = (body.get("sessionID") or "").strip()
    if not session_id:
        self._send(400, {"ok": False, "error": "sessionID required"})
        return
    try:
        data = self._agent_call(
            "POST", "/session/" + urllib.parse.quote(session_id) + "/share")
        self._send(200, {"ok": True, "session": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_unshare(self, path, identity, body, raw):
    session_id = (body.get("sessionID") or "").strip()
    if not session_id:
        self._send(400, {"ok": False, "error": "sessionID required"})
        return
    try:
        data = self._agent_call(
            "DELETE", "/session/" + urllib.parse.quote(session_id) + "/share")
        self._send(200, {"ok": True, "session": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_init(self, path, identity, body, raw):
    # /init — analyze the project and write AGENTS.md
    session_id = (body.get("sessionID") or "").strip()
    if not session_id:
        self._send(400, {"ok": False, "error": "sessionID required"})
        return
    payload = {}
    model = (body.get("model") or "").strip()
    if model and "/" in model:
        provider_id, model_id = model.split("/", 1)
        payload = {"providerID": provider_id, "modelID": model_id}
    try:
        data = self._agent_call(
            "POST",
            "/session/" + urllib.parse.quote(session_id) + "/init", payload,
            timeout=300)
        self._send(200, {"ok": True, "result": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_delete(self, path, identity, body, raw):
    session_id = (body.get("sessionID") or "").strip()
    if not session_id:
        self._send(400, {"ok": False, "error": "sessionID required"})
        return
    try:
        data = self._agent_call(
            "DELETE", "/session/" + urllib.parse.quote(session_id))
        self._send(200, {"ok": True, "result": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_agent_session_rename(self, path, identity, body, raw):
    session_id = (body.get("sessionID") or "").strip()
    title = (body.get("title") or "").strip()
    if not session_id or not title:
        self._send(400, {"ok": False, "error": "sessionID and title required"})
        return
    try:
        data = self._agent_call(
            "PATCH", "/session/" + urllib.parse.quote(session_id),
            {"title": title[:200]})
        self._send(200, {"ok": True, "session": data})
    except Exception as exc:
        self._send(500, self._agent_error(exc))


def route_post_ai_chat(self, path, identity, body, raw):
    try:
        messages = body.get("messages") or []
        model = body.get("model") or None
        if not isinstance(messages, list):
            raise ValueError("messages must be a list")
        self._send(200, _ai.ai_chat(messages, model))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_security_ai_config(self, path, identity, body, raw):
    try:
        self._send(200, _ai.save_llm_conf(body))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_system_updates_check(self, path, identity, body, raw):
    op = "check" if path.endswith("check") else "apply"
    try:
        self._send(200, start_update(op))
    except Exception as exc:
        self._send(409 if "already" in str(exc) else 500, {"ok": False, "error": str(exc)})


def route_post_themes_active(self, path, identity, body, raw):
    try:
        self._send(200, set_active_theme(body.get("id")))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_themes_upload(self, path, identity, body, raw):
    try:
        payload = validate_theme_payload(body)
        theme = save_custom_theme(payload)
        self._send(200, {"ok": True, "theme": theme})
    except FileExistsError as exc:
        self._send(409, {"ok": False, "error": str(exc)})
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_themes_delete(self, path, identity, body, raw):
    try:
        self._send(200, delete_custom_theme(body.get("id")))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_ui_router_location(self, path, identity, body, raw):
    try:
        self._send(200, set_router_location(body.get("lat"), body.get("lon")))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})


def route_post_system_self_restart(self, path, identity, body, raw):
    # Internal-use restart: writes unbound conf and restarts tuxwall service
    try:
        _ensure_unbound_local_actions()
        subprocess.Popen(["systemctl", "restart", "tuxwall.service", "--no-block"])
        self._send(200, {"ok": True})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_system_reboot(self, path, identity, body, raw):
    try:
        self._send(200, system_reboot())
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_system_hostname(self, path, identity, body, raw):
    try:
        new_name = set_hostname((body.get("hostname") or "").strip())
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
        return
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})
        return
    self._send(200, {"ok": True, "hostname": new_name})


def route_post_reservations_add(self, path, identity, body, raw):
    try:
        self._send(200, add_reservation(body))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_reservations_edit(self, path, identity, body, raw):
    try:
        self._send(200, edit_reservation(body))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_reservations_delete(self, path, identity, body, raw):
    try:
        self._send(200, delete_reservation(body))
    except ValueError as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_portforward_add(self, path, identity, body, raw):
    try:
        _fw._fw_nat_guard("portforward/add", body, identity)
        self._send(200, add_portforward(body))
    except _fw._FwRefused as exc:
        self._send(exc.status, exc.payload)
    except (ValueError, subprocess.CalledProcessError) as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_portforward_delete(self, path, identity, body, raw):
    try:
        _fw._fw_nat_guard("portforward/delete", body, identity)
        self._send(200, delete_portforward(body))
    except _fw._FwRefused as exc:
        self._send(exc.status, exc.payload)
    except (ValueError, subprocess.CalledProcessError) as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_portforward_toggle(self, path, identity, body, raw):
    try:
        _fw._fw_nat_guard("portforward/toggle", body, identity)
        self._send(200, toggle_portforward(body))
    except _fw._FwRefused as exc:
        self._send(exc.status, exc.payload)
    except (ValueError, subprocess.CalledProcessError) as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_dmz_enable(self, path, identity, body, raw):
    try:
        _fw._fw_nat_guard("dmz/enable", body, identity)
        self._send(200, enable_dmz(body))
    except _fw._FwRefused as exc:
        self._send(exc.status, exc.payload)
    except (ValueError, subprocess.CalledProcessError) as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_dmz_disable(self, path, identity, body, raw):
    try:
        _fw._fw_nat_guard("dmz/disable", body, identity)
        self._send(200, disable_dmz(body))
    except _fw._FwRefused as exc:
        self._send(exc.status, exc.payload)
    except (ValueError, subprocess.CalledProcessError) as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


def route_post_interfaces_plan(self, path, identity, body, raw):
    self._send(*interfaces_plan(body, _client_key(self)))


def route_post_devices_feeds_update(self, path, identity, body, raw):
    self._send(*_devm.devices_post(path, body, identity, _client_key(self)))


def route_post_https_settings(self, path, identity, body, raw):
    self._send(*https_post(path.rsplit("/", 1)[1], body, identity, _client_key(self)))


def route_post_interfaces_pppoe_test(self, path, identity, body, raw):
    self._send(*interfaces_pppoe_test(body))


def route_post_interfaces_apply(self, path, identity, body, raw):
    self._send(*interfaces_apply(path.rsplit("/", 1)[1], body, identity, _client_key(self)))


def route_post_wan_failover(self, path, identity, body, raw):
    """POST /api/wan/failover/test {"minutes": 1-60} and /cancel (admin): a request to
    tuxwall-wanmon, which checks the backup itself and may refuse."""
    if _wfo is None:
        self._send(503, {"ok": False, "error": "WAN failover module is not installed"})
        return
    self._send(*_wfo.control(path.rsplit("/", 1)[1], body, identity))


def route_post_interfaces_ipv6_takeover_preview(self, path, identity, body, raw):
    self._send(*ipv6_takeover_api(path.rsplit("/", 1)[1], body, identity, _client_key(self)))


def route_post_vlans_policy_delete(self, path, identity, body, raw):
    try:
        self._send(200, delete_vlan_policy(body))
    except (ValueError, subprocess.CalledProcessError) as exc:
        self._send(400, {"ok": False, "error": str(exc)})
    except Exception as exc:
        self._send(500, {"ok": False, "error": str(exc)})


POST_ROUTES = (
    ("/api/blocklists/add", route_post_blocklists_add),
    ("/api/blocklists/remove", route_post_blocklists_remove),
    ("/api/blocklists/toggle", route_post_blocklists_toggle),
    ("/api/leases/ban", route_post_leases_ban),
    ("/api/leases/unban", route_post_leases_unban),
    ("/api/blocklists/whitelist/add", route_post_blocklists_whitelist_add),
    ("/api/blocklists/whitelist/remove", route_post_blocklists_whitelist_remove),
    ("/api/rpz/add", route_post_rpz_add),
    ("/api/rpz/import", route_post_rpz_import),
    ("/api/rpz/remove", route_post_rpz_remove),
    ("/api/rpz/apply", route_post_rpz_apply),
    ("/api/rpz/feed/add", route_post_rpz_feed_add),
    ("/api/rpz/feed/refresh", route_post_rpz_feed_refresh),
    ("/api/rpz/feed/remove", route_post_rpz_feed_remove),
    ("/api/rpz/feed/toggle", route_post_rpz_feed_toggle),
    ("/api/diagnose", route_post_diagnose),
    ("/api/blocklists/update", route_post_blocklists_update),
    ("/api/wireguard/setup", route_post_wireguard_setup),
    ("/api/wireguard/peer/add", route_post_wireguard_peer_add),
    ("/api/wireguard/peer/remove", route_post_wireguard_peer_remove),
    ("/api/wireguard/peer/rename", route_post_wireguard_peer_rename),
    ("/api/wireguard/peer/config", route_post_wireguard_peer_config),
    ("/api/wireguard/start", route_post_wireguard_start),
    ("/api/system/services/action", route_post_system_services_action),
    ("/api/wireguard/stop", route_post_wireguard_stop),
    (("/api/firewall/allow", "/api/firewall/delete", "/api/firewall/move", "/api/firewall/enable", "/api/firewall/default", "/api/firewall/logging"), route_post_firewall_allow),
    ("/api/firewall/apply", route_post_firewall_apply),
    ("/api/firewall/confirm", route_post_firewall_confirm),
    ("/api/firewall/reset", route_post_firewall_reset),
    (lambda path: path.startswith("/api/firewall/snapshots"), route_post_firewall_snapshots_prefix),
    ("/api/crowdsec/ban", route_post_crowdsec_ban),
    ("/api/community/settings", route_post_community_settings),
    ("/api/crowdsec/reporting/register", route_post_crowdsec_reporting_register),
    ("/api/crowdsec/community-bans/auto", route_post_crowdsec_community_bans_auto),
    ("/api/crowdsec/unban", route_post_crowdsec_unban),
    (("/api/crowdsec/allowlists/add", "/api/crowdsec/allowlists/remove", "/api/crowdsec/allowlists/create"), route_post_crowdsec_allowlists_add),
    ("/api/plugins/install", route_post_plugins_install),
    ("/api/plugins/available", route_post_plugins_available),
    (lambda path: path.startswith("/api/plugins/"), route_post_plugins_prefix),
    ("/api/incidents/ack", route_post_incidents_ack),
    ("/api/incidents/ack-all", route_post_incidents_ack_all),
    ("/api/incidents/dismiss", route_post_incidents_dismiss),
    ("/api/incidents/silence", route_post_incidents_silence),
    ("/api/alerts/config", route_post_alerts_config),
    ("/api/alerts/test", route_post_alerts_test),
    ("/api/ddns/save", route_post_ddns_save),
    ("/api/ddns/delete", route_post_ddns_delete),
    ("/api/ddns/update", route_post_ddns_update),
    ("/api/alerts/types", route_post_alerts_types),
    ("/api/crowdsec/blocklist/add", route_post_crowdsec_blocklist_add),
    ("/api/crowdsec/blocklist/remove", route_post_crowdsec_blocklist_remove),
    ("/api/security/canary/config", route_post_security_canary_config),
    ("/api/security/canary/install", route_post_security_canary_install),
    (("/api/security/canary/libs/check", "/api/security/canary/libs/update"), route_post_security_canary_libs_check),
    (("/api/security/tripwire/config", "/api/security/tripwire/resolve", "/api/security/tripwire/checks", "/api/security/tripwire/test", "/api/security/tripwire/recovery/start", "/api/security/tripwire/recovery/extend", "/api/security/tripwire/recovery/end", "/api/security/tripwire/recovery/brief"), route_post_security_tripwire_config),
    ("/api/security/honeypot/config", route_post_security_honeypot_config),
    ("/api/security/autoban", route_post_security_autoban),
    ("/api/security/suricata/suppress", route_post_security_suricata_suppress),
    ("/api/security/aide/check", route_post_security_aide_check),
    ("/api/security/aide/update", route_post_security_aide_update),
    ("/api/domains/add", route_post_domains_add),
    ("/api/domains/update", route_post_domains_update),
    ("/api/domains/delete", route_post_domains_delete),
    ("/api/domains/import", route_post_domains_import),
    ("/api/domains/import-all", route_post_domains_import_all),
    (lambda path: path in LEGACY_BACKUP_PATHS, route_post_legacy_backup_paths),
    (lambda path: path.startswith("/api/backups/system/"), route_post_backups_system_prefix),
    (("/api/system/kea-config", "/api/system/unbound-config"), route_post_system_kea_config),
    ("/api/system/dhcp-form", route_post_system_dhcp_form),
    ("/api/system/unbound-form", route_post_system_unbound_form),
    ("/api/agent/status", route_post_agent_status),
    ("/api/agent/session", route_post_agent_session),
    ("/api/agent/models", route_post_agent_models),
    (lambda path: path.startswith("/api/agent/providers") or path == "/api/agent/models/default", route_post_agent_providers_prefix),
    ("/api/agent/permission", route_post_agent_permission),
    ("/api/agent/question", route_post_agent_question),
    ("/api/agent/question/reply", route_post_agent_question_reply),
    ("/api/agent/question/reject", route_post_agent_question_reject),
    ("/api/agent/session/new", route_post_agent_session_new),
    ("/api/agent/permission/reply", route_post_agent_permission_reply),
    ("/api/agent/message", route_post_agent_message),
    ("/api/agent/shell", route_post_agent_shell),
    ("/api/agent/command", route_post_agent_command),
    ("/api/agent/session/abort", route_post_agent_session_abort),
    ("/api/agent/session/revert", route_post_agent_session_revert),
    ("/api/agent/session/unrevert", route_post_agent_session_unrevert),
    ("/api/agent/session/summarize", route_post_agent_session_summarize),
    ("/api/agent/session/share", route_post_agent_session_share),
    ("/api/agent/session/unshare", route_post_agent_session_unshare),
    ("/api/agent/session/init", route_post_agent_session_init),
    ("/api/agent/session/delete", route_post_agent_session_delete),
    ("/api/agent/session/rename", route_post_agent_session_rename),
    ("/api/ai/chat", route_post_ai_chat),
    ("/api/security/ai-config", route_post_security_ai_config),
    (("/api/system/updates/check", "/api/system/updates/apply"), route_post_system_updates_check),
    ("/api/themes/active", route_post_themes_active),
    ("/api/themes/upload", route_post_themes_upload),
    ("/api/themes/delete", route_post_themes_delete),
    ("/api/ui/router-location", route_post_ui_router_location),
    ("/api/system/self-restart", route_post_system_self_restart),
    ("/api/system/reboot", route_post_system_reboot),
    ("/api/system/hostname", route_post_system_hostname),
    ("/api/reservations/add", route_post_reservations_add),
    ("/api/reservations/edit", route_post_reservations_edit),
    ("/api/reservations/delete", route_post_reservations_delete),
    ("/api/portforward/add", route_post_portforward_add),
    ("/api/portforward/delete", route_post_portforward_delete),
    ("/api/portforward/toggle", route_post_portforward_toggle),
    ("/api/dmz/enable", route_post_dmz_enable),
    ("/api/dmz/disable", route_post_dmz_disable),
    ("/api/interfaces/plan", route_post_interfaces_plan),
    ("/api/interfaces/pppoe-test", route_post_interfaces_pppoe_test),
    (lambda path: path in ("/api/devices/feeds/update", "/api/devices/feeds/key", "/api/devices/indicators",
             "/api/devices/alerts", "/api/devices/silence", "/api/devices/zeek-checksums",
             "/api/devices/detectors")
             or re.match(r"^/api/devices/([mwi][0-9a-f]{12,16})/(rename|expected|new-ack|quarantine|unquarantine|forget)$", path), route_post_devices_feeds_update),
    (("/api/https/settings", "/api/https/regenerate", "/api/https/custom-cert", "/api/https/dismiss-announce"), route_post_https_settings),
    (("/api/interfaces/apply", "/api/interfaces/confirm", "/api/interfaces/rollback"), route_post_interfaces_apply),
    (("/api/wan/failover/test", "/api/wan/failover/cancel"), route_post_wan_failover),
    (("/api/interfaces/ipv6-takeover/preview", "/api/interfaces/ipv6-takeover/apply", "/api/interfaces/ipv6-takeover/confirm", "/api/interfaces/ipv6-takeover/rollback", "/api/interfaces/ipv6-takeover/undo"), route_post_interfaces_ipv6_takeover_preview),
    ("/api/vlans/policy/delete", route_post_vlans_policy_delete),
)



class Handler(_agp.AgentProxy, BaseHTTPRequestHandler):

    def handle_one_request(self):
        self.command = None
        try:
            super().handle_one_request()
        except CLIENT_ABORT_ERRORS as exc:
            self.close_connection = True
            if self.command:     # not just an idle keep-alive connection reset
                _note_client_abort(self.command, (self.path or "").split("?")[0][:200], exc)

    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_asset(self, path):
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as exc:
            self._send(404, {"ok": False, "error": str(exc)})
            return
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_file(self, path, download_name, content_type="application/gzip", extra_headers=None):
        # Streamed in 1 MB chunks: archives are not read into memory.
        with open(path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Disposition", 'attachment; filename="{}"'.format(download_name))
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                if v:
                    self.send_header(k, v)
            self.end_headers()
            shutil.copyfileobj(f, self.wfile, 1048576)

    def _send_bytes(self, data, download_name, content_type="application/gzip"):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", 'attachment; filename="{}"'.format(download_name))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_auth(self, code, payload, cookie=None, clear_cookie=False):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if clear_cookie:
            self.send_header(
                "Set-Cookie",
                "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}".format(
                    SESSION_COOKIE, "; Secure" if _request_is_tls(self.headers, _peer(self)) else ""),
            )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _backup_post(self, path, body, raw, identity):
        """POST /api/backups/system/{create,restore-file,restore-files,
        preview-many,service-action,import-firewall,sanitize,upload,delete,
        pin,verify,settings,encryption,usb-copy,usb-check} (admin-only via
        the default-deny gate). Passphrases are never logged or echoed."""
        who = (identity or {}).get("username", "")
        client = _client_key(self)
        try:
            if path == "/api/backups/system/create":
                res = create_system_backup(body.get("include"), who=who)
            elif path == "/api/backups/system/restore-file":
                res = restore_system_backup_member(
                    body.get("name"), body.get("file"), who=who, client=client,
                    confirm_strict=bool(body.get("confirm_strict") or body.get("confirm_code_replace")),
                    expect_new=body.get("expect_sha256"), expect_old=body.get("expect_live_sha256"))
            elif path == "/api/backups/system/import-firewall":
                res = import_system_backup_firewall(body.get("name"), identity, client)
            elif path == "/api/backups/system/sanitize":
                res = sanitize_system_backup(body.get("name"), who=who)
            elif path == "/api/backups/system/upload":
                pw = self.headers.get("X-Backup-Passphrase") or ""
                res = upload_system_backup(raw, who=who,
                                           passphrase=urllib.parse.unquote(pw, errors="strict") if pw else None)
            elif path == "/api/backups/system/preview-many":
                res = preview_system_restore_many(body.get("name"), body.get("files"), body.get("service"))
            elif path == "/api/backups/system/restore-files":
                res = restore_system_backup_many(body.get("name"), body.get("files"), who=who, client=client,
                                                 confirm_strict=bool(body.get("confirm_strict")))
            elif path == "/api/backups/system/service-action":
                res = backup_service_action(body.get("unit"), confirm_critical=bool(body.get("confirm_critical")),
                                            who=who, client=client)
            elif path == "/api/backups/system/verify":
                res = verify_system_backup(body.get("name"))
            elif path == "/api/backups/system/settings":
                res = backup_settings_save(body, who=who)
            elif path == "/api/backups/system/encryption":
                res = backup_encryption_save(body, who=who)
            elif path == "/api/backups/system/usb-copy":
                res = backup_usb_copy(body, who=who)
            elif path == "/api/backups/system/usb-check":
                res = backup_usb_check()
            elif path == "/api/backups/system/delete":
                res = delete_system_backup((body.get("name") or "").strip(), who=who, client=client)
            elif path == "/api/backups/system/pin":
                _bk_required()
                res = {"ok": True, "pinned": _bk.set_pinned("", body.get("name"), bool(body.get("pinned", True)),
                                                            who=who)}
            else:
                self._send(404, {"ok": False, "error": "Not found"})
                return
        except Exception as exc:
            if _bk is not None and isinstance(exc, _bk.Refused):
                self._send(exc.status, exc.payload)
            elif isinstance(exc, FileNotFoundError):
                self._send(404, {"ok": False, "error": str(exc)})
            elif isinstance(exc, ValueError):
                self._send(400, {"ok": False, "error": str(exc)})
            else:
                print("[backup] %s failed: %r" % (path, exc), flush=True)
                self._send(500, {"ok": False, "error": str(exc)})
            return
        self._send(200, res)

    def do_GET(self):
        path = self.path.split("?")[0]
        agent_ro = None
        if self.headers.get(AGENT_API_TOKEN_HEADER) is not None:
            agent_ro = _agent_ro_identity(self, path)
            if agent_ro is None:
                return
        if path == "/api/agent/events":
            identity = _session_identity(self.headers)
            if identity is None:
                self._send(401, {"ok": False, "error": "Authentication required"})
                return
            # Handled before the ADMIN_GET_PREFIXES gate below, so it needs
            # its own check: this stream carries the agent's command output.
            if not _is_admin(identity):
                self._send(403, {"ok": False, "error": "Administrator role required"})
                return
            self._agent_events_sse()
            return
        if path == "/api/auth/session":
            self._send(200, auth_session_state(_session_identity(self.headers)))
            return
        if agent_ro is not None:
            identity = agent_ro
        else:
            identity = _session_identity(self.headers) if path.startswith("/api/") else None
        if path.startswith("/api/") and identity is None:
            self._send(401, {"ok": False, "error": "Authentication required"})
            return
        if (path.startswith(ADMIN_GET_PREFIXES) and not _is_admin(identity)):
            self._send(403, {"ok": False, "error": "Administrator role required"})
            return
        if path == "/api/auth/users":
            try:
                self._send(200, list_users(identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            return
        for match, route in GET_ROUTES:
            if _route_match(match, path):
                route(self, path, identity)
                return
        self._send(404, {"ok": False, "error": "Not found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        if self.headers.get(AGENT_API_TOKEN_HEADER) is not None:
            self._send(403, {"ok": False, "error": "The agent read token is GET-only"})
            return
        # Every POST route lives under /api/ (nginx proxies nothing else).
        if not path.startswith("/api/"):
            self._send(404, {"ok": False, "error": "Not found"})
            return
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        # Lightweight CSRF check: when the browser sends Origin/Referer, its
        # host must match the Host we were reached on. Same-origin dashboard
        # traffic is unaffected; cross-site form posts are rejected. An
        # Origin without a host ("null": sandboxed frames, cross-origin
        # redirects) counts as foreign (route-permission suite, 2026-11-23).
        origin = self.headers.get("Origin") or self.headers.get("Referer")
        if origin:
            try:
                o_host = urllib.parse.urlsplit(origin).hostname or ""
            except Exception:
                o_host = ""
            try:  # urlsplit: also right for an IPv6 literal Host ("[fd00::1]:80")
                h_host = urllib.parse.urlsplit("//" + (self.headers.get("Host") or "").strip()).hostname or ""
            except Exception:
                h_host = ""
            if not o_host or o_host.lower() != h_host.lower():
                self._send(403, {"ok": False, "error": "Cross-site request rejected"})
                return
        length = int(self.headers.get("Content-Length") or 0)
        raw = b""
        body = {}
        if length:
            maxlen = 104857600 if path == "/api/backups/system/upload" else 262144
            if path == "/api/firewall/snapshots/upload":
                maxlen = 4 * 1024 * 1024
            if length > maxlen:
                self._send(413, {"ok": False, "error": "Payload too large"})
                return
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                body = {}
        if not isinstance(body, dict):
            body = {}

        if path == "/api/auth/login":
            ip = _client_key(self)
            try:
                result = attempt_login(body, ip)
            except PermissionError as exc:
                self._send_auth(403, {"ok": False, "error": str(exc)})
                return
            except ValueError as exc:
                self._send_auth(400, {"ok": False, "error": str(exc)})
                return
            except Exception:
                self._send_auth(500, {"ok": False, "error": "Login failed"})
                return
            if result.get("totp_required"):
                # Password accepted; no session until the second factor is given.
                self._send_auth(200, result)
                return
            cookie = _session_cookie_value(
                self.headers,
                _create_session(result["username"], result.get("role", "viewer")),
                _peer(self),
            )
            self._send_auth(200, result, cookie=cookie)
            return

        if path == "/api/auth/logout":
            _drop_session(self.headers)
            self._send_auth(200, {"ok": True}, clear_cookie=True)
            return

        if path == "/api/auth/setup":
            ip = _client_key(self)
            try:
                result = setup_first_admin(body, ip)
            except PermissionError as exc:
                self._send_auth(403, {"ok": False, "error": str(exc)})
                return
            except ValueError as exc:
                self._send_auth(400, {"ok": False, "error": str(exc)})
                return
            except Exception:
                self._send_auth(500, {"ok": False, "error": "Setup failed"})
                return
            cookie = _session_cookie_value(
                self.headers,
                _create_session(result["username"], "admin"),
                _peer(self),
            )
            self._send_auth(200, result, cookie=cookie)
            return

        # OpenCanary webhook: loopback-only, token-gated, no session auth.
        if path == "/api/canary/hit":
            if _client_key(self) not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                self._send(403, {"ok": False, "error": "Forbidden"})
                return
            if not hmac.compare_digest(qs.get("token", [""])[0] or "",
                                       _dec.ensure_canary_token()):
                self._send(403, {"ok": False, "error": "Forbidden"})
                return
            self._send(200, _dec.handle_canary_hit(body))
            return

        # Internal self-restart: trusted-local (loopback + internal token)
        # or an admin session. 2026-11-03 audit: the old check trusted the
        # peer IP alone, so any local process (SSRF from the co-hosted
        # public forum, malware) reached this unauthenticated.
        if path == "/api/system/self-restart":
            ident_sr = _session_identity(self.headers)
            if not _is_trusted_local(self) and not _is_admin(ident_sr):
                self._send(403, {"ok": False, "error": "Forbidden"})
                return
            try:
                _ensure_unbound_local_actions()
                subprocess.Popen(["systemctl", "restart", "unbound.service"])
                subprocess.Popen(["systemctl", "restart", "tuxwall.service"])
                self._send(200, {"ok": True})
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})
            return

        identity = _session_identity(self.headers) if path.startswith("/api/") else None
        if path.startswith("/api/") and identity is None:
            # local-only exemption so the systemd timer can trigger updates
            # without a browser session. 2026-11-03 audit: requires the
            # internal token, not just a loopback peer (SSRF defense).
            if path == "/api/blocklists/update" and _is_trusted_local(self):
                identity = {"username": "system-timer", "role": "admin", "owner": False}
            else:
                self._send(401, {"ok": False, "error": "Authentication required"})
                return

        # Default-deny role gate. Everything that changes state, reads
        # credentials, or reaches the AI agent requires an admin; viewers are
        # limited to the self-service account actions listed above.
        if path.startswith("/api/") and not _is_admin(identity):
            if path not in VIEWER_POST_PATHS:
                self._send(403, {"ok": False, "error": "Administrator role required"})
                return

        if path == "/api/auth/password":
            try:
                self._send(200, change_password(body, identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/auth/totp/setup":
            try:
                self._send(200, totp_setup(identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            return

        if path == "/api/auth/totp/confirm":
            try:
                self._send(200, totp_confirm(body, identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            return

        if path == "/api/auth/totp/disable":
            try:
                self._send(200, totp_disable(body, identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            return

        if path == "/api/auth/users/add":
            try:
                self._send(200, add_user(body, identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/auth/users/delete":
            try:
                self._send(200, delete_user(body, identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/auth/users/update":
            try:
                self._send(200, update_user(body, identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/auth/users/enabled":
            try:
                self._send(200, set_user_enabled(body, identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/auth/users/password":
            try:
                self._send(200, reset_user_password(body, identity))
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
            return

        if identity.get("role") != "admin":
            self._send(403, {"ok": False, "error": "Administrator access required"})
            return

        if path == "/api/baselines":
            save_baselines(body)
            self._send(200, {"ok": True})
            return

        if path == "/api/sqm":
            try:
                self._send(200, sqm_apply(body.get("up_mbit"), body.get("down_mbit"),
                                          (body.get("wan") or "").strip() or None))
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
                return
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})
                return
            return

        if path == "/api/sqm/speedtest/start":
            try:
                opts = sqm_test_options(body, raw)
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
                return
            try:
                self._send(200, sqm_speedtest_start(**opts))
            except ValueError as exc:
                self._send(409, {"ok": False, "error": str(exc)})
                return
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})
                return
            return

        if path == "/api/sqm/ookla/accept":
            # a person in the dashboard accepts a licence: refuse a POST without Origin/Referer too
            if not (self.headers.get("Origin") or self.headers.get("Referer")):
                self._send(403, {"ok": False, "error": "Origin header required"})
                return
            try:
                accept = sqm_ookla_options(body, raw)
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
                return
            try:
                self._send(200, sqm_ookla_accept(identity, accept))
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)[:200]})
            return

        if path == "/api/dhcp/subnets":
            try:
                self._send(200, save_dhcp_subnet(body or {}))
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
                return
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})
                return
            return

        for match, route in POST_ROUTES:
            if _route_match(match, path):
                route(self, path, identity, body, raw)
                return
        self._send(404, {"ok": False, "error": "Not found"})

    def log_message(self, fmt, *args):
        pass


UNBOUND_LOCAL_ACTIONS_CONF = "/etc/unbound/unbound.conf.d/log-local-actions.conf"
UNBOUND_LOCAL_ACTIONS_RE = re.compile(
    r"unbound\[\d+\].*?info:\s+\S+\s+always_nxdomain\s+(\d+\.\d+\.\d+\.\d+)@\d+\s+(\S+?\.?)\s+(\w+)\s+IN"
)
TRAFFIC_JOURNAL_RE = re.compile(
    r"^(\S+)\s+\S+\s+unbound\[\d+\]"
)

TUXWALL_SERVICE_FILE = "/etc/systemd/system/tuxwall.service"
TUXWALL_SERVICE_CONTENT = """\
[Unit]
Description=Network Dashboard API
After=network.target kea-dhcp4-server.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 /var/www/html/includes/api_server.py
ExecReload=/bin/kill -USR1 $MAINPID
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=/etc/wireguard /etc/ufw /etc/systemd/system /etc/tuxwall /etc/unbound

[Install]
WantedBy=multi-user.target
"""

def _ensure_service_reload():
    """Add ExecReload to tuxwall.service if missing, then daemon-reload."""
    try:
        current = open(TUXWALL_SERVICE_FILE).read()
        if "ExecReload" not in current:
            with open(TUXWALL_SERVICE_FILE, "w") as f:
                f.write(TUXWALL_SERVICE_CONTENT)
            subprocess.run(["systemctl", "daemon-reload"],
                           capture_output=True, text=True, timeout=10)
    except Exception:
        pass

UNBOUND_RSYSLOG_RULE = "/etc/rsyslog.d/45-tuxwall-unbound.conf"
# same bytes as the packaged /usr/share/tuxwall/rsyslog/45-tuxwall-unbound.conf
UNBOUND_RSYSLOG_CONTENT = (
    "# TuxWall 2026-11-03: unbound's log-local-actions (always_nxdomain block\n"
    "# notifications) are consumed by the dashboard's Traffic Monitor from\n"
    "# JOURNALD (journalctl -u unbound), not from this file. Duplicating them\n"
    "# into /var/log/syslog wrote ~583k lines/day of noise for nothing.\n"
    "# Drop them here; journald is unaffected (and has its own size caps).\n"
    "if $programname == 'unbound' and $msg contains 'always_nxdomain' then stop\n"
)
_UNBOUND_RSYSLOG_SKIPPED = []   # non-empty once the self-heal write failed


def _ensure_unbound_local_actions():
    """Keep log-local-actions on (the Traffic Monitor reads block events from
    journald) while keeping the resulting syslog noise suppressed via an
    rsyslog drop rule. Idempotent: only writes/reloads what is missing."""
    wrote_conf = False
    if not os.path.exists(UNBOUND_LOCAL_ACTIONS_CONF):
        try:
            with open(UNBOUND_LOCAL_ACTIONS_CONF, "w") as f:
                f.write("server:\n    log-local-actions: yes\n")
            wrote_conf = True
        except Exception:
            pass
    # The package's postinst installs the rsyslog rule (3.3.5+). This is only
    # a best-effort self-heal after someone deleted it: tuxwall.service's
    # sandbox keeps /etc/rsyslog.d read-only, so the write normally fails -
    # skip quietly and say so once per process (no retry storm per poll).
    if (not _UNBOUND_RSYSLOG_SKIPPED and not os.path.exists(UNBOUND_RSYSLOG_RULE)
            and os.path.isdir(os.path.dirname(UNBOUND_RSYSLOG_RULE))):
        try:
            with open(UNBOUND_RSYSLOG_RULE, "w") as f:
                f.write(UNBOUND_RSYSLOG_CONTENT)
            subprocess.run(["systemctl", "restart", "rsyslog"],
                           capture_output=True, text=True, timeout=10)
        except Exception as exc:
            _UNBOUND_RSYSLOG_SKIPPED.append(True)
            print("tuxwall: %s is missing and cannot be re-created here (%s); unbound block "
                  "notices also go to syslog until it is back: sudo dpkg-reconfigure tuxwall"
                  % (UNBOUND_RSYSLOG_RULE, getattr(exc, "strerror", None) or exc), flush=True)
    if wrote_conf:
        try:
            subprocess.run(["unbound-control", "reload"],
                           capture_output=True, text=True, timeout=10)
        except Exception:
            pass

_TRAFFIC_CACHE = {"ts": 0, "data": None}
_TRAFFIC_CACHE_TTL = 5  # seconds; one snapshot shared by all tabs/pollers
_TRAFFIC_CACHE_LOCK = threading.Lock()


def build_traffic_monitor():
    """Return merged, time-sorted traffic events from UFW log + Unbound local-actions."""
    now = time.time()
    with _TRAFFIC_CACHE_LOCK:
        if _TRAFFIC_CACHE["data"] is not None and now - _TRAFFIC_CACHE["ts"] < _TRAFFIC_CACHE_TTL:
            return _TRAFFIC_CACHE["data"]
    _ensure_unbound_local_actions()
    entries = []

    # --- UFW log (last 512 KB) ---
    try:
        with open(UFW_LOG, "r", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 524288))
            text = f.read()
    except Exception:
        text = ""

    for line in text.splitlines():
        m = EVENT_RE.match(line.strip())
        if not m:
            continue
        g = m.groupdict()
        action = g["action"]
        iface_in  = g.get("in", "") or ""
        iface_out = g.get("out", "") or ""
        direction = "in" if iface_in else "out"
        src = g.get("src", "") or ""
        dst = g.get("dst", "") or ""
        # Skip multicast/IGMP noise with no real src
        if action == "BLOCK" and src in ("0.0.0.0", ""):
            continue
        entries.append({
            "ts":        g["ts"],
            "type":      "fw-block" if action == "BLOCK" else "fw-allow",
            "source":    "Firewall",
            "direction": direction,
            "src":       src,
            "dst":       dst,
            "proto":     g.get("proto", "") or "",
            "port":      g.get("dpt", "") or g.get("spt", "") or "",
            "iface":     iface_in or iface_out,
            "detail":    "",
        })

    # --- Unbound local-actions (DNS blocklist hits) via journald ---
    try:
        proc = subprocess.run(
            ["journalctl", "-u", "unbound", "--no-pager", "-n", "300",
             "--output=short-iso", "--since", "1 hour ago"],
            capture_output=True, text=True, timeout=8
        )
        for line in proc.stdout.splitlines():
            m = UNBOUND_LOCAL_ACTIONS_RE.search(line)
            if not m:
                continue
            client_ip  = m.group(1)
            domain     = m.group(2).rstrip(".").lstrip("/")
            rec_type   = m.group(3)   # A, AAAA, MX, etc.
            if not domain or domain.startswith("_"):
                continue
            ts_raw = line.split()[0] if line else ""
            entries.append({
                "ts":        ts_raw,
                "type":      "dns-block",
                "source":    "DNS Blocklist",
                "direction": "out",
                "src":       client_ip,
                "dst":       domain,
                "proto":     "DNS",
                "port":      "53",
                "iface":     "",
                "detail":    f"{rec_type} blocked",
            })
    except Exception:
        pass

    # Sort newest first, cap at 150
    entries.sort(key=lambda x: x["ts"], reverse=True)
    entries = entries[:150]

    result = {"ok": True, "entries": entries}
    with _TRAFFIC_CACHE_LOCK:
        _TRAFFIC_CACHE["ts"] = time.time()
        _TRAFFIC_CACHE["data"] = result
    return result


def build_diagnose(target):
    """Check whether a domain or IP is blocked by firewall, DNS blocklist, or CrowdSec."""
    target = (target or "").strip().lower().rstrip(".")
    if not target:
        return {"ok": False, "error": "No target provided"}

    results = []
    is_ip = bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", target))

    # --- 1. DNS blocklist check ---
    if not is_ip:
        blocked_by_dns = False
        try:
            with open(BLOCKLIST_CONF, "r", errors="replace") as f:
                content = f.read()
            # Unbound blocklist format: local-zone: "domain." always_nxdomain
            if f'"{target}."' in content or f'"{target}"' in content:
                blocked_by_dns = True
        except Exception:
            pass
        if not blocked_by_dns:
            # Also check custom blocklist file (exact line match — a
            # substring test would false-positive, e.g. ample.com in
            # example.com, and match #-commented lines)
            try:
                with open("/etc/tuxwall/custom-blocklist.txt") as f:
                    entries = {ln.strip().lower() for ln in f
                               if ln.strip() and not ln.strip().startswith("#")}
                if target.lower() in entries:
                    blocked_by_dns = True
            except Exception:
                pass
        results.append({
            "check":   "DNS Blocklist",
            "blocked": blocked_by_dns,
            "detail":  f"{target} is in the Unbound blocklist — DNS queries will return NXDOMAIN" if blocked_by_dns
                       else f"{target} is not in the DNS blocklist",
            "action":  "Remove from blocklist in the DNS Blocklists page" if blocked_by_dns else "",
        })

        # --- 2. Live DNS resolution test ---
        try:
            proc = subprocess.run(
                ["dig", "+short", "+time=3", target],
                capture_output=True, text=True, timeout=6
            )
            answer = proc.stdout.strip()
            if not answer:
                dns_result = "No answer — domain may not exist, or DNS is blocking it"
                dns_ok = False
            else:
                dns_result = f"Resolves to: {answer.splitlines()[0]}"
                dns_ok = True
        except Exception as e:
            dns_result = f"DNS lookup failed: {e}"
            dns_ok = False
        results.append({
            "check":   "DNS Resolution",
            "blocked": not dns_ok,
            "detail":  dns_result,
            "action":  "Check Unbound logs or blocklist" if not dns_ok else "",
        })

    # --- 3. CrowdSec ban check ---
    try:
        proc = subprocess.run(
            ["cscli", "decisions", "list", "--ip", target, "--output", "json"],
            capture_output=True, text=True, timeout=8
        )
        decisions = json.loads(proc.stdout or "[]") or []
        cs_blocked = bool(decisions)
        results.append({
            "check":   "CrowdSec",
            "blocked": cs_blocked,
            "detail":  f"{target} has {len(decisions)} active CrowdSec decision(s)" if cs_blocked
                       else f"{target} is not banned by CrowdSec",
            "action":  f"Run: cscli decisions delete --ip {target}" if cs_blocked else "",
        })
    except Exception:
        results.append({
            "check":   "CrowdSec",
            "blocked": None,
            "detail":  "CrowdSec not available",
            "action":  "",
        })

    # --- 4. Custom IP blocklist check ---
    if is_ip:
        ip_blocked = False
        try:
            with open("/etc/tuxwall/custom-blocklist.txt") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line == target:
                        ip_blocked = True
                        break
        except Exception:
            pass
        results.append({
            "check":   "Custom IP Blocklist",
            "blocked": ip_blocked,
            "detail":  f"{target} is in the custom IP blocklist" if ip_blocked
                       else f"{target} is not in the custom IP blocklist",
            "action":  "Remove from /etc/tuxwall/custom-blocklist.txt" if ip_blocked else "",
        })

    # --- 5. UFW rules check ---
    try:
        proc = subprocess.run(
            ["ufw", "status", "verbose"],
            capture_output=True, text=True, timeout=8
        )
        ufw_out = proc.stdout
        # Look for explicit DENY/REJECT rules matching the target
        deny_match = any(
            target in line and ("DENY" in line or "REJECT" in line)
            for line in ufw_out.splitlines()
        )
        allow_match = any(
            target in line and "ALLOW" in line
            for line in ufw_out.splitlines()
        )
        if deny_match:
            detail = f"{target} matches an explicit UFW DENY/REJECT rule"
            action = "Check rules: ufw status numbered"
        elif allow_match:
            detail = f"{target} matches an explicit UFW ALLOW rule"
            action = ""
        else:
            detail = f"No explicit UFW rule for {target} — default policy applies"
            action = ""
        results.append({
            "check":   "UFW Firewall Rules",
            "blocked": deny_match,
            "detail":  detail,
            "action":  action,
        })
    except Exception:
        results.append({
            "check":   "UFW Firewall Rules",
            "blocked": None,
            "detail":  "UFW not available",
            "action":  "",
        })

    overall = any(r["blocked"] for r in results if r["blocked"] is not None)
    return {
        "ok":      True,
        "target":  target,
        "blocked": overall,
        "results": results,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Port Forwarding + DMZ
# ─────────────────────────────────────────────────────────────────────────────

PF_PERSIST   = "/etc/tuxwall/portforward.json"
DMZ_PERSIST  = "/etc/tuxwall/dmz.json"


def _lan_iface():
    """LAN interface: interfaces.json, else the one carrying 192.168.1.0/24."""
    topo = _topo("lan_device")
    if topo:
        return topo
    try:
        r = subprocess.run(
            ["ip", "-j", "addr"], capture_output=True, text=True, timeout=5
        )
        for iface in json.loads(r.stdout or "[]"):
            for a in iface.get("addr_info", []):
                if a.get("family") == "inet" and a.get("local", "").startswith("192.168.1."):
                    return iface.get("ifname", "enp6s0")
    except Exception:
        pass
    return "enp6s0"


def _lan_subnet():
    """e.g. '192.168.1.0/24' (interfaces.json LAN, else legacy detection)"""
    addr = _topo("lan_address")
    if addr:
        try:
            return str(ipaddress.ip_interface(addr).network)
        except ValueError:
            pass
    try:
        r = subprocess.run(
            ["ip", "-j", "addr"], capture_output=True, text=True, timeout=5
        )
        for iface in json.loads(r.stdout or "[]"):
            for a in iface.get("addr_info", []):
                if a.get("family") == "inet" and a.get("local", "").startswith("192.168.1."):
                    net = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network
                    return str(net)
    except Exception:
        pass
    return "192.168.1.0/24"


def _gateway_ip():
    """Gateway's own LAN IP (interfaces.json LAN, else legacy detection)."""
    addr = _topo("lan_address")
    if addr:
        try:
            return str(ipaddress.ip_interface(addr).ip)
        except ValueError:
            pass
    try:
        r = subprocess.run(
            ["ip", "-j", "addr"], capture_output=True, text=True, timeout=5
        )
        for iface in json.loads(r.stdout or "[]"):
            for a in iface.get("addr_info", []):
                if a.get("family") == "inet" and a.get("local", "").startswith("192.168.1."):
                    return a["local"]
    except Exception:
        pass
    return "192.168.1.1"


def _ipt_backend():
    """
    Return the correct iptables binary for the active backend.
    UFW on this system uses iptables-nft; the 'iptables' alternative
    may point to iptables-legacy which is a different (empty) ruleset.
    We detect which backend actually has UFW chains loaded.
    """
    for binary in ("iptables-nft", "iptables-legacy", "iptables"):
        try:
            r = subprocess.run(
                [binary, "-t", "filter", "-L", "ufw-before-input", "-n"],
                capture_output=True, text=True, timeout=5
            )
            if r.returncode == 0:
                return binary
        except FileNotFoundError:
            continue
    return "iptables"


_IPT_BIN = None


def _get_ipt_bin():
    global _IPT_BIN
    if _IPT_BIN is None:
        _IPT_BIN = _ipt_backend()
    return _IPT_BIN


def _ipt(*args, table="filter", check=True):
    """Run iptables (correct backend) with the given args."""
    cmd = [_get_ipt_bin(), "-t", table] + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if check and r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout or "iptables failed").strip())
    return r.returncode == 0


def _ipt_rule_exists(table, chain, *rule_args):
    """True if the rule already exists (iptables -C)."""
    return _ipt("-C", chain, *rule_args, table=table, check=False)


# ── Port Forwarding ──────────────────────────────────────────────────────────

def _load_pf():
    try:
        with open(PF_PERSIST) as f:
            return json.load(f)
    except Exception:
        return []


def _save_pf(rules):
    os.makedirs(os.path.dirname(PF_PERSIST), exist_ok=True)
    with open(PF_PERSIST, "w") as f:
        json.dump(rules, f, indent=2)


def _pf_wan():
    """The WAN for port forwards and the DMZ: wan.primary_wan(). None found -> ValueError (the
    routes answer 400 with the message; the boot restore logs it): never a rule for an interface
    that is not there (before 3.6.0 a silent "enp5s0")."""
    wan = _wan.primary_wan()
    if not wan:
        raise ValueError("No WAN interface found (no wan_iface setting, no WAN role, no default route) - "
                         "port forwards and the DMZ need one")
    return wan


def _apply_pf_rule(rule):
    """Insert a single port forward into iptables (idempotent)."""
    wan  = _pf_wan()
    lan  = _lan_iface()
    ext  = str(rule["ext_port"])
    dst  = rule["int_ip"]
    dpt  = str(rule["int_port"])
    proto = rule["proto"]   # tcp | udp | both

    protos = ["tcp", "udp"] if proto == "both" else [proto]
    for p in protos:
        # PREROUTING DNAT
        dnat_args = ["-i", wan, "-p", p, "--dport", ext,
                     "-j", "DNAT", "--to-destination", f"{dst}:{dpt}"]
        if not _ipt_rule_exists("nat", "PREROUTING", *dnat_args):
            _ipt("-A", "PREROUTING", *dnat_args, table="nat")

        # FORWARD accept for the forwarded traffic
        fwd_args = ["-i", wan, "-o", lan, "-p", p,
                    "-d", dst, "--dport", dpt, "-m", "state",
                    "--state", "NEW,ESTABLISHED,RELATED", "-j", "ACCEPT"]
        if not _ipt_rule_exists("filter", "FORWARD", *fwd_args):
            _ipt("-A", "FORWARD", *fwd_args)


def _remove_pf_rule(rule):
    """Remove a single port forward from iptables."""
    wan  = _pf_wan()
    lan  = _lan_iface()
    ext  = str(rule["ext_port"])
    dst  = rule["int_ip"]
    dpt  = str(rule["int_port"])
    proto = rule["proto"]

    protos = ["tcp", "udp"] if proto == "both" else [proto]
    for p in protos:
        dnat_args = ["-i", wan, "-p", p, "--dport", ext,
                     "-j", "DNAT", "--to-destination", f"{dst}:{dpt}"]
        if _ipt_rule_exists("nat", "PREROUTING", *dnat_args):
            _ipt("-D", "PREROUTING", *dnat_args, table="nat")

        fwd_args = ["-i", wan, "-o", lan, "-p", p,
                    "-d", dst, "--dport", dpt, "-m", "state",
                    "--state", "NEW,ESTABLISHED,RELATED", "-j", "ACCEPT"]
        if _ipt_rule_exists("filter", "FORWARD", *fwd_args):
            _ipt("-D", "FORWARD", *fwd_args)


def build_portforward():
    rules = _load_pf()
    wan = _wan.primary_wan() if rules else ""
    if rules and not wan:   # no WAN: nothing can be active; say why instead of guessing an interface
        for rule in rules:
            rule["active"] = False
        return {"ok": True, "rules": rules, "wan": "",
                "error": "No WAN interface found (no wan_iface setting, no WAN role, no default route)"}
    # Enrich with live iptables state
    for rule in rules:
        ext = str(rule["ext_port"])
        dst = rule["int_ip"]
        dpt = str(rule["int_port"])
        proto = rule["proto"]
        protos = ["tcp", "udp"] if proto == "both" else [proto]
        active = all(
            _ipt_rule_exists("nat", "PREROUTING",
                             "-i", wan, "-p", p, "--dport", ext,
                             "-j", "DNAT", "--to-destination", f"{dst}:{dpt}")
            for p in protos
        )
        rule["active"] = active
    return {"ok": True, "rules": rules}


def add_portforward(body):
    label    = (body.get("label") or "").strip()
    proto    = (body.get("proto") or "tcp").strip().lower()
    int_ip   = (body.get("int_ip") or "").strip()
    try:
        ext_port = int(body.get("ext_port", 0))
        int_port = int(body.get("int_port") or ext_port)
    except (TypeError, ValueError):
        raise ValueError("Ports must be integers")

    if proto not in ("tcp", "udp", "both"):
        raise ValueError("proto must be tcp, udp, or both")
    if not (1 <= ext_port <= 65535) or not (1 <= int_port <= 65535):
        raise ValueError("Port out of range 1–65535")
    if not int_ip:
        raise ValueError("Internal IP is required")
    ipaddress.ip_address(int_ip)   # validate

    rules = _load_pf()
    # Check for duplicate external port + proto
    for r in rules:
        if r["ext_port"] == ext_port and (r["proto"] == proto or proto == "both" or r["proto"] == "both"):
            raise ValueError(f"External port {ext_port} is already forwarded")

    rule = {
        "id":       str(uuid4())[:8],
        "label":    label,
        "proto":    proto,
        "ext_port": ext_port,
        "int_ip":   int_ip,
        "int_port": int_port,
        "enabled":  True,
    }
    _apply_pf_rule(rule)
    rules.append(rule)
    _save_pf(rules)
    return {"ok": True, "rule": rule}


def delete_portforward(body):
    rid = (body.get("id") or "").strip()
    if not rid:
        raise ValueError("id is required")
    rules = _load_pf()
    target = next((r for r in rules if r["id"] == rid), None)
    if not target:
        raise ValueError("Rule not found")
    _remove_pf_rule(target)
    _save_pf([r for r in rules if r["id"] != rid])
    return {"ok": True}


def toggle_portforward(body):
    rid = (body.get("id") or "").strip()
    if not rid:
        raise ValueError("id is required")
    rules = _load_pf()
    target = next((r for r in rules if r["id"] == rid), None)
    if not target:
        raise ValueError("Rule not found")
    if target["enabled"]:
        _remove_pf_rule(target)
        target["enabled"] = False
    else:
        _apply_pf_rule(target)
        target["enabled"] = True
    _save_pf(rules)
    return {"ok": True, "enabled": target["enabled"]}


# ── DMZ ──────────────────────────────────────────────────────────────────────

def _load_dmz():
    try:
        with open(DMZ_PERSIST) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_dmz(data):
    os.makedirs(os.path.dirname(DMZ_PERSIST), exist_ok=True)
    with open(DMZ_PERSIST, "w") as f:
        json.dump(data, f, indent=2)


def _apply_dmz_isolation(ip):
    """
    Isolate a DMZ client from the rest of the LAN while allowing:
      - DMZ → gateway (DNS, DHCP, management)
      - DMZ → WAN (outbound internet)
      - WAN → DMZ (inbound, handled by port forwards)
      - established return traffic
    Blocks:
      - DMZ → any other LAN host
    """
    lan_subnet = _lan_subnet()
    gw         = _gateway_ip()
    wan        = _pf_wan()
    lan        = _lan_iface()

    # 1. Allow DMZ client to reach the gateway (DNS port 53, DHCP is broadcast, any)
    gw_args = ["-s", ip, "-d", gw, "-i", lan, "-j", "ACCEPT"]
    if not _ipt_rule_exists("filter", "FORWARD", *gw_args):
        _ipt("-I", "FORWARD", "1", *gw_args)

    # 2. Allow established/related return traffic back to DMZ client
    est_args = ["-d", ip, "-o", lan, "-m", "state",
                "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"]
    if not _ipt_rule_exists("filter", "FORWARD", *est_args):
        _ipt("-I", "FORWARD", "2", *est_args)

    # 3. Allow DMZ client outbound to WAN
    wan_args = ["-s", ip, "-i", lan, "-o", wan, "-j", "ACCEPT"]
    if not _ipt_rule_exists("filter", "FORWARD", *wan_args):
        _ipt("-I", "FORWARD", "3", *wan_args)

    # 4. Block DMZ client from reaching any other LAN host (DROP, not REJECT,
    #    so port scanning the LAN from DMZ is silent)
    drop_args = ["-s", ip, "-d", lan_subnet, "-j", "DROP"]
    if not _ipt_rule_exists("filter", "FORWARD", *drop_args):
        _ipt("-A", "FORWARD", *drop_args)


def _remove_dmz_isolation(ip):
    """Remove DMZ isolation rules for a client."""
    lan_subnet = _lan_subnet()
    gw         = _gateway_ip()
    wan        = _pf_wan()
    lan        = _lan_iface()

    rules_to_remove = [
        ("filter", "FORWARD", ["-s", ip, "-d", gw, "-i", lan, "-j", "ACCEPT"]),
        ("filter", "FORWARD", ["-d", ip, "-o", lan, "-m", "state",
                               "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"]),
        ("filter", "FORWARD", ["-s", ip, "-i", lan, "-o", wan, "-j", "ACCEPT"]),
        ("filter", "FORWARD", ["-s", ip, "-d", lan_subnet, "-j", "DROP"]),
    ]
    for table, chain, args in rules_to_remove:
        if _ipt_rule_exists(table, chain, *args):
            _ipt("-D", chain, *args, table=table, check=False)


def build_dmz():
    """Return DMZ-enabled clients merged with live lease data."""
    dmz = _load_dmz()

    # Get all known clients from leases
    leases_data = build_leases()
    clients = []
    for lease in leases_data.get("leases", []):
        ip = lease.get("ip", "")
        enabled = ip in dmz
        has_reservation = lease.get("static", False)
        clients.append({
            "ip":              ip,
            "hostname":        lease.get("hostname", ""),
            "mac":             lease.get("mac", ""),
            "online":          lease.get("online", False),
            "has_reservation": has_reservation,
            "dmz_enabled":     enabled,
            "dmz_note":        dmz.get(ip, {}).get("note", "") if enabled else "",
        })

    # Sort: DMZ-enabled first, then by IP
    clients.sort(key=lambda c: (not c["dmz_enabled"],
                                [int(x) for x in c["ip"].split(".")
                                 if x.isdigit()]))
    return {
        "ok":        True,
        "clients":   clients,
        "dmz_count": sum(1 for c in clients if c["dmz_enabled"]),
        "warning":   (
            "DMZ clients share the LAN subnet. Isolation is enforced via "
            "iptables FORWARD rules that drop DMZ→LAN traffic. The DMZ client "
            "can still reach the gateway and the internet."
        ),
    }


def enable_dmz(body):
    ip   = (body.get("ip") or "").strip()
    note = (body.get("note") or "").strip()
    if not ip:
        raise ValueError("IP is required")
    ipaddress.ip_address(ip)

    dmz = _load_dmz()
    if ip in dmz:
        return {"ok": True, "already_enabled": True}

    _apply_dmz_isolation(ip)
    dmz[ip] = {"note": note, "enabled_at": time.time()}
    _save_dmz(dmz)
    return {"ok": True}


def disable_dmz(body):
    ip = (body.get("ip") or "").strip()
    if not ip:
        raise ValueError("IP is required")

    dmz = _load_dmz()
    if ip not in dmz:
        return {"ok": True, "already_disabled": True}

    _remove_dmz_isolation(ip)
    dmz.pop(ip, None)
    _save_dmz(dmz)
    return {"ok": True}


NAT_RESTORE_RETRY = 15      # s between restore attempts while no WAN is found (3.6.0)


def _restore_nat_once():
    """Re-apply the stored port forwards and DMZ rules; True when one waited for a WAN."""
    no_wan = False
    # Port forwards
    for rule in _load_pf():
        if rule.get("enabled", True):
            try:
                _apply_pf_rule(rule)
            except Exception as exc:
                no_wan |= isinstance(exc, ValueError) and "No WAN" in str(exc)
                print(f"[boot] PF restore failed for {rule.get('id')}: {exc}", flush=True)

    # DMZ isolation
    dmz = _load_dmz()
    for ip in dmz:
        try:
            _apply_dmz_isolation(ip)
        except Exception as exc:
            no_wan |= isinstance(exc, ValueError) and "No WAN" in str(exc)
            print(f"[boot] DMZ restore failed for {ip}: {exc}", flush=True)
    return no_wan


def _restore_nat_wait(sleep=time.sleep):
    """No WAN at boot (no setting, no role, no default route yet): retry every NAT_RESTORE_RETRY s,
    at once after the networkd-dispatcher hook touched the WAN stamp, until a WAN is found."""
    last = _wan._stamp()
    while True:
        for _ in range(NAT_RESTORE_RETRY):
            sleep(1)
            if _wan._stamp() > last:
                break
        last = _wan._stamp()
        if _wan.primary_wan():
            print("[boot] WAN found - restoring the port forwards / DMZ rules", flush=True)
            if not _restore_nat_once():
                return


def _restore_nat_on_boot():
    """Re-apply all stored port forward and DMZ rules on API startup; without a WAN yet, keep
    retrying in the background (before 3.6.0 they went onto a guessed "enp5s0")."""
    if _restore_nat_once():
        threading.Thread(target=_restore_nat_wait, name="nat-restore-wait", daemon=True).start()


# ─────────────────────────────────────────────────────────────────────────────
# VLAN management
# ─────────────────────────────────────────────────────────────────────────────

VLAN_PERSIST_FILE = "/etc/tuxwall/vlans.json"


_IF_AP_CACHE = {"at": 0.0, "data": None, "busy": False}
_IF_AP_LOCK = threading.Lock()
_IF_AP_TTL = 300


def _if_ap_fetch():
    """Read-only OpenWrt plugin calls (vlan-list + overview SSH to the APs)."""
    data = None
    try:
        if not os.path.isfile(os.path.join(_ph.PLUGINS_DIR, "openwrt", "plugin.json")):
            data = {"status": "absent"}
        elif not _ph._plugin_load_config("openwrt").get("enabled", True):
            data = {"status": "disabled"}
        else:
            vl = _ph.plugin_action("openwrt", "vlan-list", {})
            ov = _ph.plugin_action("openwrt", "overview", {})
            if ov.get("configured") is False or vl.get("configured") is False:
                data = {"status": "unconfigured", "error": ov.get("error") or vl.get("error") or ""}
            else:
                vaps = []
                for ap in ov.get("aps") or []:
                    for v in ap.get("vaps") or []:
                        vaps.append({"ap": ap.get("name") or ap.get("ip") or "", "ssid": v.get("ssid") or "",
                                     "network": v.get("network") or "", "clients": v.get("clients") or 0,
                                     "up": bool(v.get("up"))})
                errs = [str(e.get("host", "")) + ": " + str(e.get("error", "")) for e in ov.get("errors") or []
                        if isinstance(e, dict)]
                if ov.get("error"):
                    errs.append(str(ov["error"]))
                data = {"status": "ok" if (vaps or ov.get("ok")) else "error",
                        "error": "; ".join(errs)[:300],
                        "vlans": vl.get("vlans") or [] if vl.get("ok") else [], "vaps": vaps}
    except Exception as exc:
        data = {"status": "error", "error": str(exc)[:300]}
    data["at"] = int(time.time())
    with _IF_AP_LOCK:
        _IF_AP_CACHE.update(at=time.time(), data=data, busy=False)


def _if_ap_info(wait=0.0, refresh=False):
    """Cached AP/SSID data for the Interfaces -> VLANs tab and the plan.
    Never blocks longer than `wait`; a refresh runs in the background."""
    with _IF_AP_LOCK:
        d = _IF_AP_CACHE["data"]
        if d is not None and not refresh and time.time() - _IF_AP_CACHE["at"] < _IF_AP_TTL:
            return d
        if not _IF_AP_CACHE["busy"]:
            _IF_AP_CACHE["busy"] = True
            threading.Thread(target=_if_ap_fetch, name="if-ap-fetch", daemon=True).start()
    end = time.time() + wait
    while time.time() < end:
        time.sleep(0.2)
        with _IF_AP_LOCK:
            if not _IF_AP_CACHE["busy"]:
                return _IF_AP_CACHE["data"]
    with _IF_AP_LOCK:
        d = _IF_AP_CACHE["data"]
    return dict(d, refreshing=True) if d is not None else {"status": "pending"}


def interfaces_get(path, raw_path=""):
    """GET /api/interfaces, /api/interfaces/policy|vlans (read-only)."""
    if _topology is None:
        return 503, {"ok": False, "error": "Interface topology module is not installed"}
    try:
        try:
            _topology.ensure()  # first use: record the live roles (never overwrites)
        except Exception:
            pass
        if path.endswith("/policy"):
            return 200, _topology.current_policy()
        if path.endswith("/vlans"):
            import assign_plan
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(raw_path or path).query)
            aps = _if_ap_info(wait=1.5, refresh=(q.get("refresh") or [""])[0] == "1")
            return 200, assign_plan.vlans(aps=aps)
        view = _topology.interfaces_view()
        try:
            import assign_apply
            view["pending"] = assign_apply.pending()
        except Exception:
            view["pending"] = []
        return 200, view
    except Exception as exc:
        return 500, {"ok": False, "error": str(exc)}


def interfaces_plan(body, session_ip=""):
    """POST /api/interfaces/plan (admin). Read-only: renders and validates
    in a temp dir, writes nothing to the live configuration."""
    if _topology is None:
        return 503, {"ok": False, "error": "Interface topology module is not installed"}
    try:
        res = _topology.plan(body if isinstance(body, dict) else {}, session_ip=session_ip,
                             aps=lambda: _if_ap_info(wait=12))
        return (200 if res.get("ok") else 400), res
    except Exception as exc:
        return 500, {"ok": False, "error": str(exc)}


def interfaces_pppoe_test(body):
    """POST /api/interfaces/pppoe-test {"port"} (admin): the connection wizard's PPPoE test -
    does a PPPoE server answer on that port? Discovery only (no session, no login), so the
    current WAN keeps working. Changes nothing."""
    try:
        import pppoe
    except Exception:
        return 503, {"ok": False, "error": "PPPoE support is not installed"}
    port = (body or {}).get("port") if isinstance(body, dict) else ""
    res = pppoe.discover(port if isinstance(port, str) else "")
    return (200 if res.get("ok") else 400), res


def _assign_fw_guard(res, client_ip=""):
    """Firewall guard for an interface/policy plan: refuse (409) when the
    rendered ufw files add a critical/high invariant violation."""
    if _fw_guard is None:
        return None
    names = {"/etc/ufw/" + n: n for n in _fw_guard.UFW_FILES}
    names["/etc/default/ufw"] = "default"
    new = {names[p]: f.get("new") or "" for p, f in (res.files or {}).items() if p in names}
    if not new:
        return None
    try:
        ctx = _fw._fw_ctx(client_ip)
        rec = (res.files or {}).get("/etc/tuxwall/interfaces.json")
        if rec and rec.get("new"):
            ctx._wan = ((json.loads(rec["new"]).get("wan") or {}).get("device")) or None
        cur = _fw_guard.load_ruleset(ctx)
        prop = _fw_guard.load_ruleset(ctx, files=new, raw=cur.get("raw"))
        g = _fw_guard.check(cur, prop, ctx)
    except Exception as exc:
        print("[fw] interfaces guard error: %r" % exc, flush=True)
        return None
    if g["ok"]:
        return None
    return 409, {"ok": False, "error": g["summary"], "guard": g}


# ---- Dashboard HTTPS (Settings -> Security -> HTTPS) ----
# The certificate/nginx logic lives in includes/https_tls.py, shared with
# the package's /usr/local/sbin/tuxwall-tls wrapper (postinst, renewal
# timer). Status is read-only and works everywhere (also with an
# owner-managed HTTPS site); changes need the packaged wrapper.
def _https_mod():
    import https_tls
    return https_tls


def https_status():
    try:
        m = _https_mod()
        return m.status(m.Env())
    except Exception as exc:
        return {"ok": False, "error": "HTTPS status unavailable: %s" % str(exc)[:200]}


# --- Integration summary (Home Assistant) -----------------------------------
# --- Devices (devicewatch state views, admin overlays, WireGuard peer snapshot, quarantine, device alerts): www/includes/devices_api.py 
import devices_api as _devm  # noqa: E402
_devm.bind(_Globals(globals()))


# Devices (devices_api.py): the paths built from BLOCKLIST_DIR stay here (import time)
DEVICES_SHARED_DIR = os.path.join(BLOCKLIST_DIR, "shared")


DEVICES_WG_SNAPSHOT = os.path.join(DEVICES_SHARED_DIR, "wg-peers.json")


DEVICES_WG_SNAPSHOT_LEGACY = os.path.join(BLOCKLIST_DIR, "wg-peers.json")


DEVICE_ALERT_STATE = os.path.join(BLOCKLIST_DIR, "device-alerts.json")


INTEG_DEVICES_RECENT = 10


def _integ_devices_recent():
    """Newest active findings and new devices for Home Assistant's events
    (generic reasons only, as viewers see them - never an indicator)."""
    devices, findings, _gen, _run = _devm._devices_state()
    if devices is None:
        return [], []
    names = {d["id"]: d.get("name") or "" for d in devices}
    types = {d["id"]: d.get("type") for d in devices}
    act = sorted((f for f in findings if not _dw.suppressed(f) and f.get("id")),
                 key=lambda f: -(f.get("last") or 0))[:INTEG_DEVICES_RECENT]
    recent = [{"id": f["id"], "severity": f.get("severity"), "reason": _dw.public_reason(f),
               "device": f.get("device"), "device_name": names.get(f.get("device"), ""),
               "first": int(f.get("first") or 0), "last": int(f.get("last") or 0),
               "guidance": _devm._devices_guidance(f, types.get(f.get("device")), first_only=True)} for f in act]
    new = sorted((d for d in devices if d.get("health") == "new" or
                  (not d.get("baseline") and time.time() - (d.get("first_seen") or 0) < _dw.NEW_DEVICE_SECONDS)),
                 key=lambda d: -(d.get("first_seen") or 0))[:INTEG_DEVICES_RECENT]
    return recent, [{"id": d["id"], "name": d.get("name") or "", "zone": d.get("zone_name") or d.get("zone") or "",
                     "vendor": d.get("vendor") or "", "first_seen": int(d.get("first_seen") or 0),
                     "guidance": _devm._devices_guidance("new_device", d.get("type"), first_only=True)} for d in new]


def _integ_worst_guidance(w):
    """First "What to do" step of the summary's worst finding (HA attribute)."""
    if not w or _dg is None:
        return None
    devices, findings, _gen, _run = _devm._devices_state()
    f = next((x for x in findings or [] if x.get("device") == w.get("device") and x.get("severity") == w.get("severity")
              and int(x.get("last") or 0) == int(w.get("last") or 0) and not _dw.suppressed(x)), None)
    if f is None:
        return None
    dev = next((d for d in devices or [] if d["id"] == f.get("device")), {})
    return _devm._devices_guidance(f, dev.get("type"), first_only=True)


def _integ_devices():
    s = _devm.build_devices_summary()
    if not s.get("available"):
        return {"ok": False, "error": "device monitoring has no data yet"}
    w = s.get("worst")
    s["recent_findings"], s["recent_new"] = _integ_devices_recent()
    return {"ok": True, "running": s["running"], "devices": s["devices"], "online": s["online"],
            "new_24h": s["new_24h"], "flagged": s["flagged"], "critical": s["critical"], "warning": s["warning"],
            "quarantined": s["quarantined"],
            "worst": {"severity": w["severity"], "reason": w["reason"], "device_name": w["device_name"],
                      "last": w["last"], "guidance": _integ_worst_guidance(w)} if w else None,
            "findings": s.get("recent_findings") or [], "new_devices": s.get("recent_new") or []}


# GET /api/integration/summary: everything the Home Assistant integration
# shows, in a few KB - instead of eight endpoints per poll (~100 KB, and
# /api/crowdsec alone was MBs). Each section has its own stale-while-
# revalidate cache (_SwrCache) built in the background: a request starts the
# refreshes it needs, waits at most INTEGRATION_WAIT seconds, and answers
# with what it has - a slow or failing source is flagged (ok false, or
# stale true with its last good value) instead of delaying or failing the
# whole response. Counts and states only: no logs, paths or keys.
INTEGRATION_SUMMARY_SCHEMA = 1
INTEGRATION_WAIT = 2.0
# Without core_services.py only: mirrors CORE_SERVICES in
# integrations/home-assistant/tuxwall/const.py (the integration's own
# fallback for routers before 3.4.2). With it, services.units is the
# essential list (core_services.ENTRIES) with status/ok per unit.
INTEGRATION_CORE_UNITS = (
    "unbound.service", "kea-dhcp4-server.service", "radvd.service", "nginx.service",
    "suricata.service", "crowdsec.service", "crowdsec-firewall-bouncer.service",
    "wg-quick@wg0.service", "tuxwall.service", "tuxwall-agent.service",
    "tuxwall-nat.service", "tuxwall-sqm.service",
)
INTEGRATION_UNIT_KEYS = ("unit", "active", "sub", "desc", "label", "group", "kind", "status", "ok", "counted")
INTEGRATION_WAN_SAMPLE_MAX_AGE = 90     # latency samples arrive every ~11-15 s
INTEGRATION_PEER_ONLINE = 180           # WireGuard handshake younger than this
APT_LISTS_DIR = "/var/lib/apt/lists"


def _integ_services():
    res = list_system_services()
    services = res.get("services") or []
    by_unit = {s.get("unit"): s for s in services}
    ess = res.get("essential")
    if ess and ess.get("units"):
        # 3.4.2: the router's essential list (HA 1.4.0 follows it; older HA filters by its own list)
        units = [{k: r.get(k) for k in INTEGRATION_UNIT_KEYS} for r in ess["units"]]
    else:
        units = [{"unit": u, "active": by_unit[u].get("active"), "sub": by_unit[u].get("sub"),
                  "desc": by_unit[u].get("desc")}
                 for u in INTEGRATION_CORE_UNITS if u in by_unit]
    return {"ok": True,
            "units": units,
            "essential": bool(ess and ess.get("units")),
            "healthy": (ess or {}).get("healthy"), "counted": (ess or {}).get("counted"),
            "failed": sum(1 for s in services if s.get("active") == "failed"),
            # 3.4.0: functional problems of active units (Kea without a DHCP
            # socket, Unbound not answering); HA 1.3.2 counts them as unhealthy
            "health": _alg._svc_health_problems()}


def _integ_security():
    mon = _sec.get_security_monitor()
    st = mon.snapshot().get("stats") or {}
    top = mon.top_countries(time.time() - 86400, 3)
    return {"ok": True, "hits_1m": st.get("hits_1m"), "hits_10m": st.get("hits_10m"),
            "hits": st.get("hits"), "unique_ips": st.get("unique_ips"), "countries": st.get("countries"),
            "top_countries_24h": top}


def _integ_firewall():
    t = _fw._ufw_log_traffic()
    return {"ok": True, "block": t.get("block"), "allow": t.get("allow")}


def _integ_crowdsec():
    # the panel cache flags itself stale after 30 s (and refreshes in the
    # background); for the summary only a snapshot older than the decision
    # list's own TTL counts as stale
    out = _crowd.build_crowdsec_summary()
    if out.get("ok"):
        out["stale"] = bool(out.get("stale")) and \
            time.time() - (out.get("updated_at") or 0) > _crowd._CROWDSEC_DEC_TTL
    return out


def _integ_dns():
    d = build_dns()
    if not d.get("ok"):
        return {"ok": False, "error": d.get("error") or "unbound unavailable"}
    t = d.get("totals") or {}
    return {"ok": True, "queries": t.get("queries"), "nxdomain": t.get("nxdomain"),
            "hitrate": t.get("hitrate"), "extended": bool(d.get("extended"))}


def _integ_blocklist():
    return {"ok": True, "domains": _dnsf.count_blocked_domains(), "updated_at": _dnsf.last_blocklist_update(),
            "status": _dnsf.BLOCKLIST_STATE.get("status")}


def _boot_time():
    try:
        with open("/proc/stat") as f:
            for line in f:
                if line.startswith("btime "):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _integ_system():
    s = build_system()
    usage = s.get("usage") or {}
    wan = s.get("wan") or {}
    return {"ok": True,
            "system": {"hostname": s.get("hostname"), "cpu_pct": usage.get("cpu_pct"),
                       "mem_pct": usage.get("mem_pct"), "disk_pct": usage.get("disk_pct"),
                       "swap_pct": usage.get("swap_pct"), "load": usage.get("load"),
                       "temp_c": (s.get("cpu") or {}).get("temp"), "uptime": s.get("uptime"),
                       "boot_time": _boot_time(), "kernel": s.get("kernel")},
            "wan": {"ifname": wan.get("ifname"), "state": wan.get("state"), "ipv4": wan.get("ipv4"),
                    "ipv6": (wan.get("ipv6") or [])[:2], "gateway6": bool(wan.get("gateway6"))}}


def _integ_tarpit():
    hp = _dec.build_honeypot()
    conf, st = hp.get("conf") or {}, hp.get("state") or {}
    stats = st.get("stats") or {}
    return {"ok": True, "enabled": bool(conf.get("enabled")), "listening": bool(st.get("listening")),
            "active": int(st.get("active_count") or 0), "total": int(stats.get("total") or 0),
            "unique": int(stats.get("unique") or 0), "banned": int(stats.get("banned") or 0),
            "sources_24h": int(st.get("sources_24h") or 0), "started_at": st.get("started_at"),
            "log": [str(x)[:200] for x in (st.get("log") or [])[-5:]]}


def _integ_canary():
    c = _dec.build_canary()
    return {"ok": True, "active": bool(c.get("active")), "events_24h": c.get("events_24h"),
            "sources_24h": c.get("sources_24h"), "creds_24h": c.get("creds_24h"),
            "bans_active": c.get("bans_active")}


def _integ_tripwire():
    t = _tw.tripwire_status()
    tripped = bool(t.get("tripped"))
    return {"ok": True, "mode": t.get("mode"), "enabled": bool(t.get("enabled")), "tripped": tripped,
            "phase": t.get("phase"),
            "level": (t.get("trip_mode") if tripped else t.get("strength")) or None,
            "reason": t.get("reason") if tripped else None,
            "since": t.get("since") if tripped else None,
            "trips": t.get("trips") or 0, "resolved_at": t.get("resolved_at")}


def _integ_community():
    rs = _com.reporting_status()
    last_ok, last_err = rs.get("last_report"), rs.get("last_error_at")
    if not rs.get("enabled"):
        status = "off"
    elif last_err and (not last_ok or last_err > last_ok):
        status = "error"
    elif rs.get("queue_length"):
        status = "queued"
    else:
        status = "ok"
    return {"ok": True, "status": status, "enabled": bool(rs.get("enabled")), "last_report": last_ok,
            "last_error_at": last_err, "queue": rs.get("queue_length"), "sent_24h": rs.get("sent_24h"),
            "paused": bool(rs.get("paused")), "held": bool(rs.get("held"))}


def _integ_wireguard():
    w = _wgm.build_wireguard()
    peers = w.get("peers") or []
    now = time.time()
    return {"ok": True, "configured": bool(w.get("configured")),
            "up": bool((w.get("interface") or {}).get("up")), "peers": len(peers),
            "online": sum(1 for p in peers if (p.get("last_handshake") or 0) > now - INTEGRATION_PEER_ONLINE)}


def _integ_dhcp():
    d = build_leases()
    if not d.get("ok"):
        return {"ok": False, "error": d.get("error") or "Kea unavailable"}
    leases = d.get("leases") or []
    active = [x for x in leases if x.get("expires") is not None]
    return {"ok": True, "leases": len(active), "online": sum(1 for x in active if x.get("online")),
            "reserved": sum(1 for x in leases if x.get("static"))}


def _integ_backup():
    if _bk is None:
        return {"ok": False, "error": "Backup module unavailable"}
    st = _bk.load_state()
    ok, fail = st.get("last_success") or {}, st.get("last_failure") or {}
    try:
        stale_days = _bk.load_settings().get("stale_days")
    except Exception:
        stale_days = None
    return {"ok": True, "last_success": ok.get("finished"), "last_failure": fail.get("finished"),
            "failed": bool(fail.get("finished")) and (fail.get("finished") or 0) > (ok.get("finished") or 0),
            "running": bool((st.get("last_run") or {}).get("running")), "stale_days": stale_days}


def _integ_https():
    h = https_status()
    if not h.get("ok"):
        return {"ok": False, "error": h.get("error") or "HTTPS status unavailable"}
    mode, cert, source = h.get("mode"), None, None
    if mode == "owner-managed":
        certs = [s.get("cert") for s in h.get("owner_sites") or []]
        certs = [c for c in certs if isinstance(c, dict) and not c.get("error") and c.get("not_after")]
        if certs:
            cert, source = min(certs, key=lambda c: c["not_after"]), "owner"
    elif mode == "active":
        if h.get("in_use") == "custom":
            cert, source = h.get("custom"), "custom"
        elif h.get("in_use") == "tuxwall":
            cert, source = h.get("cert"), "tuxwall"
    if not isinstance(cert, dict) or cert.get("error"):
        cert = None
    ca = h.get("ca") if isinstance(h.get("ca"), dict) and not h["ca"].get("error") else {}
    return {"ok": True, "mode": mode, "source": source if cert else None,
            "expires": (cert or {}).get("not_after"), "days_left": (cert or {}).get("days_left"),
            "ca_expires": ca.get("not_after") if source == "tuxwall" else None}


def _version_key(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v or "")))


def _apt_candidate(pkg="tuxwall", lists_dir=None):
    """(newest version, index mtime) of pkg in apt's downloaded TuxWall
    indexes (what `apt policy` sees after the last apt update)."""
    best, at = None, None
    for path in glob.glob(os.path.join(lists_dir or APT_LISTS_DIR, "*tuxwall*_Packages")):
        try:
            with open(path, errors="replace") as f:
                text = f.read(4 << 20)
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        for stanza in text.split("\n\n"):
            fields = dict(re.findall(r"^([A-Za-z-]+):[ \t]*(.*)$", stanza, re.M))
            if fields.get("Package") != pkg or not fields.get("Version"):
                continue
            v = fields["Version"].strip()
            if best is None or _version_key(v) > _version_key(best):
                best = v
            at = max(at or 0, mtime)
    return best, (int(at) if at else None)


def _integ_update():
    installed = _dpkg_version("tuxwall") or TUXWALL_VERSION
    latest, checked = _apt_candidate()
    if latest and _version_key(installed) > _version_key(latest):
        latest = installed          # a build newer than the repository's
    return {"ok": True, "installed": installed, "latest": latest, "checked_at": checked,
            "source": "apt" if latest else None}


_INTEG_SECTIONS = (
    # (name, ttl seconds, builder name) - builders are looked up at call
    # time, so tests can stub them
    ("services", 10, "_integ_services"),
    ("security", 5, "_integ_security"),
    ("firewall", 15, "_integ_firewall"),
    ("crowdsec", 10, "_integ_crowdsec"),
    ("dns", 15, "_integ_dns"),
    ("blocklist", 60, "_integ_blocklist"),
    ("system", 10, "_integ_system"),
    ("tarpit", 5, "_integ_tarpit"),
    ("canary", 60, "_integ_canary"),
    ("tripwire", 10, "_integ_tripwire"),
    ("community", 10, "_integ_community"),
    ("wireguard", 15, "_integ_wireguard"),
    ("dhcp", 60, "_integ_dhcp"),
    ("backup", 60, "_integ_backup"),
    ("https", 600, "_integ_https"),
    ("update", 600, "_integ_update"),
    ("devices", 30, "_integ_devices"),
)


def _integ_safe(builder):
    try:
        out = globals()[builder]()
    except Exception as exc:
        print("[integration] %s failed: %r" % (builder, exc), flush=True)
        return {"ok": False, "error": str(exc)[:200]}
    return out if isinstance(out, dict) else {"ok": False, "error": "no data"}


_INTEG_CACHES = {name: _crowd._SwrCache("integ-" + name, ttl, (lambda b=builder: _integ_safe(b)))
                 for name, ttl, builder in _INTEG_SECTIONS}


def _integ_wan(system, stale):
    """WAN section: addresses from the system section, connectivity from the
    latency monitor's newest ping batch (read live)."""
    wan = {"ifname": None, "state": None, "ipv4": None, "ipv6": [], "gateway6": False}
    wan.update((system or {}).get("wan") or {})
    try:
        lat = _mon.get_latency_monitor().latest()
    except Exception:
        lat = None
    now = time.time()
    online = None
    if lat is not None:
        age = now - lat["ts"]
        online = age <= INTEGRATION_WAN_SAMPLE_MAX_AGE and lat["loss_pct"] < 100
    if system is not None and not wan.get("ifname"):
        online = False                       # no default route
    wan.update({"ok": system is not None or lat is not None, "stale": stale,
                "online": online,
                "ipv6_ready": bool(wan.get("ipv6")) and bool(wan.get("gateway6")),
                "latency_ms": lat["avg_ms"] if lat and lat["loss_pct"] < 100 else None,
                "loss_pct": lat["loss_pct"] if lat else None,
                "jitter_ms": lat["jitter_ms"] if lat else None,
                "sample_at": int(lat["ts"]) if lat else None,
                "target": _mon.LATENCY_TARGET})
    return wan


def build_integration_summary(wait=None):
    """Waits (up to `wait` s) for the refreshes this call started and for
    sections with no value yet; a refresh already running from an earlier
    call (a slow source) is not waited for - its last value is served."""
    now = time.time()
    deadline = now + (INTEGRATION_WAIT if wait is None else wait)
    started = {name: cache.kick() for name, cache in _INTEG_CACHES.items()}
    out = {"ok": True, "schema": INTEGRATION_SUMMARY_SCHEMA}
    for name, _ttl, _b in _INTEG_SECTIONS:
        cache = _INTEG_CACHES[name]
        data, stale = cache.wait(deadline if started[name] or cache.peek()[0] is None else 0, ref=now)
        if data is None:
            out[name] = {"ok": False, "stale": True, "error": cache.error or "not ready yet"}
            continue
        sec = {k: v for k, v in data.items() if k != "ok"}
        sec["stale"] = bool(stale or sec.get("stale"))
        out[name] = dict(sec, ok=True)
    system = out["system"] if out["system"].get("ok") else None
    out["wan"] = _integ_wan(system, bool(system and system["stale"]))
    if system is not None:
        out["system"] = dict({k: v for k, v in system["system"].items()}, ok=True, stale=system["stale"])
    else:
        out["system"] = {k: v for k, v in out["system"].items() if k != "wan"}
    upd = out["update"]
    out["tuxwall_version"] = (upd.get("installed") if upd.get("ok") else None) or TUXWALL_VERSION
    out["generated_at"] = int(time.time())
    return out


def https_post(action, body, identity, client=""):
    """POST /api/https/{settings,regenerate,custom-cert,dismiss-announce} (admin)."""
    body = body if isinstance(body, dict) else {}
    try:
        m = _https_mod()
    except Exception as exc:
        return 503, {"ok": False, "error": "HTTPS module missing: %s" % exc}
    env = m.Env()
    who = "%s@%s" % ((identity or {}).get("username") or "?", client or "?")
    if action == "dismiss-announce":
        # the one-time "dashboard is now on HTTPS" notice after an upgrade
        if os.path.exists(env.announce):
            m._log(env, "upgrade notice dismissed by %s" % who)
        res = m.dismiss_announce(env)
        return 200, dict(res, announce=m.announce_info(env))
    if not os.path.exists(env.wrapper):
        return 409, {"ok": False, "error": "TuxWall's own HTTPS arrives with the package upgrade "
                                           "(tuxwall-tls is not installed yet)."}
    if action == "settings":
        changes = {}
        for k in ("enabled", "redirect", "hsts"):
            if k in body:
                if not isinstance(body[k], bool):
                    return 400, {"ok": False, "error": "%s must be true or false" % k}
                changes[k] = body[k]
        if not changes:
            return 400, {"ok": False, "error": "nothing to change (enabled, redirect, hsts)"}
        if changes.get("enabled") or changes.get("hsts") or "redirect" in changes:
            st = m.status(env)
            if st.get("mode") == "owner-managed":
                return 409, {"ok": False, "error": "HTTPS is set up outside TuxWall (%s) - change it there."
                                                   % "; ".join(st.get("reasons") or [])}
        m._log(env, "settings by %s: %s" % (who, json.dumps(changes)))
        ok, res = m.apply_settings(env, changes)
    elif action == "regenerate":
        m._log(env, "regenerate by %s" % who)
        res = m.refresh(env, reload=True, force_cert=True)
        ok = bool(res.get("ok"))
    elif action == "custom-cert":
        if body.get("clear") is True:
            changes = {"custom_cert": "", "custom_key": ""}
        else:
            cert, key = body.get("cert"), body.get("key")
            if not (isinstance(cert, str) and isinstance(key, str) and cert.strip() and key.strip()):
                return 400, {"ok": False, "error": "give the certificate and key file paths"}
            changes = {"custom_cert": cert.strip(), "custom_key": key.strip()}
        m._log(env, "custom certificate by %s: %s" % (who, changes.get("custom_cert") or "cleared"))
        ok, res = m.apply_settings(env, changes)
    else:
        return 404, {"ok": False, "error": "Not found"}
    out = {"ok": ok, "message": res.get("message", ""), "result": res, "status": m.status(env)}
    if not ok:
        out["error"] = res.get("message") or "HTTPS change failed"
    return (200 if ok else 409), out


def _https_refresh_later(reason, delay=8.0):
    """After an interface Apply/confirm/rollback: new addresses -> new SANs
    and listeners (certificate re-issued, nginx -t, reload). Background,
    after the network settled; a no-op until the package installed
    tuxwall-tls."""
    try:
        m = _https_mod()
        env = m.Env()
    except Exception:
        return
    if not os.path.exists(env.wrapper):
        return

    def run():
        time.sleep(delay)
        try:
            res = m.refresh(env, reload=True)
            print("[https] refresh after %s: %s" % (reason, res.get("message")), flush=True)
        except Exception as exc:
            print("[https] refresh after %s failed: %r" % (reason, exc), flush=True)
    threading.Thread(target=run, name="https-refresh", daemon=True).start()


def interfaces_apply(action, body, identity, session_ip=""):
    """POST /api/interfaces/apply|confirm|rollback (admin).

    423 only while /etc/tuxwall/interfaces.json says "apply_locked":
    "always" (an admin's opt-in, 3.4.2; open by default). The confirm window
    reuses the firewall confirm-or-rollback timer (_fw_schedule_revert)."""
    try:
        import assign_apply
    except Exception as exc:
        return 503, {"ok": False, "error": "Interface apply module is not installed: %s" % exc}
    body = body if isinstance(body, dict) else {}
    try:
        if assign_apply.is_locked() and not (action != "apply" and assign_apply.pending()):
            return assign_apply.locked_response()
        if action == "apply":
            def timeout_rollback(aid):
                out = assign_apply.rollback(aid, "timeout")
                _https_refresh_later("interface rollback (timeout)")
                return out

            def schedule(aid, ttl):
                _fw._fw_schedule_revert("assign:" + aid, "interface assignment " + aid,
                                    lambda: timeout_rollback(aid), ttl)
            _fw._fw_autosnap("interfaces apply", identity)
            code, res = assign_apply.apply(body, session_ip=session_ip,
                                           user=(identity or {}).get("username", ""), schedule=schedule,
                                           guard=lambda res: _assign_fw_guard(res, session_ip))
        else:
            aid = str(body.get("id") or "")
            with _fw._FW_CONFIRM_LOCK:
                _fw._FW_PENDING.pop("assign:" + aid, None)
            if action == "confirm":
                code, res = assign_apply.confirm(aid)
            else:
                code, res = assign_apply.rollback(aid or None, "manual")
        if code == 200 and not (isinstance(res, dict) and res.get("after_reboot")):
            # addresses may have changed: dashboard certificate SANs + listeners
            _https_refresh_later("interface " + action)
        return code, res
    except Exception as exc:
        return 500, {"ok": False, "error": str(exc)}


def ipv6_takeover_api(action, body, identity, session_ip=""):
    """IPv6 take-over wizard (3.5.3, admin; GET under ADMIN_GET_PREFIXES,
    POST behind the admin gate; the agent's read-only token has no path here).
    GET (action None): preview + the running job + Undo; "job": the job only.
    POST preview (read-only, other choices) | apply (the reviewed plan_hash)
    | confirm | rollback (the interfaces confirm window: _fw_schedule_revert,
    60 s, then everything is restored) | undo (restores the backup later)."""
    try:
        import assign_apply
        import ipv6_takeover
    except Exception as exc:
        return 503, {"ok": False, "error": "IPv6 take-over module is not installed: %s" % exc}
    body = body if isinstance(body, dict) else {}
    user = (identity or {}).get("username", "")
    try:
        env = ipv6_takeover.Env()
        if action == "job":
            return 200, {"ok": True, "job": ipv6_takeover.job(), "undo": ipv6_takeover.undo_info(env)}
        if action in (None, "preview"):
            choice = {"hint": body.get("hint"), "nets": body.get("nets")} if action else None
            return 200, {"ok": True, "preview": ipv6_takeover.public(ipv6_takeover.analyse(env, choice)),
                         "job": ipv6_takeover.job(), "undo": ipv6_takeover.undo_info(env),
                         "pending": assign_apply.pending()}
        if action == "apply":
            def schedule(aid, ttl):
                _fw._fw_schedule_revert("assign:" + aid, "IPv6 take-over " + aid,
                                    lambda: assign_apply.rollback(aid, "timeout"), ttl)
            return ipv6_takeover.start(body, env=env, user=user, session_ip=session_ip, schedule=schedule)
        if action in ("confirm", "rollback"):
            aid = str(body.get("id") or "")
            if not aid.startswith("v6to-"):
                return 400, {"ok": False, "error": "No IPv6 take-over with that id."}
            p = [x for x in assign_apply.pending() if x["id"] == aid]
            if p and not p[0].get("confirmable"):
                return 409, {"ok": False, "error": "The health check is still running; it rolls back by itself on failure."}
            with _fw._FW_CONFIRM_LOCK:
                _fw._FW_PENDING.pop("assign:" + aid, None)
            return assign_apply.confirm(aid) if action == "confirm" else assign_apply.rollback(aid, "manual")
        if action == "undo":
            if assign_apply.pending():
                return 409, {"ok": False, "error": "Another interface change is waiting for confirmation."}
            return ipv6_takeover.undo(env, user)
        return 404, {"ok": False, "error": "Not found"}
    except Exception as exc:
        return 500, {"ok": False, "error": str(exc)}


def _load_vlan_persist():
    """Load persisted VLAN metadata (name, policy notes)."""
    try:
        with open(VLAN_PERSIST_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_vlan_persist(data):
    os.makedirs(os.path.dirname(VLAN_PERSIST_FILE), exist_ok=True)
    with open(VLAN_PERSIST_FILE, "w") as f:
        json.dump(data, f, indent=2)


def build_vlans():
    """Return all VLAN interfaces, their addresses, and inter-VLAN UFW policies."""

    # --- live interfaces via iproute2 ---
    try:
        r = subprocess.run(
            ["ip", "-j", "-d", "link", "show"],
            capture_output=True, text=True, timeout=5
        )
        links = json.loads(r.stdout or "[]")
    except Exception:
        links = []

    try:
        r = subprocess.run(
            ["ip", "-j", "addr", "show"],
            capture_output=True, text=True, timeout=5
        )
        addrs_raw = json.loads(r.stdout or "[]")
    except Exception:
        addrs_raw = []

    addr_map = {}
    for iface in addrs_raw:
        name = iface.get("ifname", "")
        addr_map[name] = [
            f"{a['local']}/{a['prefixlen']}"
            for a in iface.get("addr_info", [])
            if a.get("family") in ("inet", "inet6")
        ]

    persist = _load_vlan_persist()

    vlans = []
    for link in links:
        li = link.get("linkinfo", {})
        if li.get("info_kind") != "vlan":
            continue
        name = link.get("ifname", "")
        vid = li.get("info_data", {}).get("id", "")
        parent = link.get("link", "")
        state = link.get("operstate", "UNKNOWN")
        mtu = link.get("mtu", "")
        addresses = addr_map.get(name, [])
        meta = persist.get(name, {})
        vlans.append({
            "iface":     name,
            "vlan_id":   vid,
            "parent":    parent,
            "state":     state,
            "mtu":       mtu,
            "addresses": addresses,
            "label":     meta.get("label", ""),
        })

    # --- physical interfaces (candidates for VLAN parent) ---
    parents = []
    for link in links:
        li = link.get("linkinfo", {})
        kind = li.get("info_kind") or ""
        if kind in ("vlan", "wireguard", "loopback", "bridge"):
            continue
        flags = link.get("flags", [])
        if "LOOPBACK" in flags:
            continue
        parents.append(link.get("ifname", ""))

    # --- inter-VLAN UFW policies stored in persist ---
    policies = persist.get("__policies__", [])

    return {"ok": True, "vlans": vlans, "parents": parents, "policies": policies}


def delete_vlan_policy(body):
    pid = (body.get("id") or "").strip()
    if not pid:
        raise ValueError("policy id is required")

    persist = _load_vlan_persist()
    policies = persist.get("__policies__", [])
    target = next((p for p in policies if p["id"] == pid), None)
    if not target:
        raise ValueError("policy not found")

    # Remove from UFW by matching rule text
    try:
        r = subprocess.run(
            ["ufw", "status", "numbered"],
            capture_output=True, text=True, timeout=8
        )
        for line in reversed(r.stdout.splitlines()):
            m = re.match(r"\[\s*(\d+)\]", line)
            if m and target["src"] in line and target["dst"] in line:
                subprocess.run(
                    ["ufw", "--force", "delete", m.group(1)],
                    capture_output=True, text=True, timeout=10
                )
                break
    except Exception:
        pass

    persist["__policies__"] = [p for p in policies if p["id"] != pid]
    _save_vlan_persist(persist)
    return {"ok": True}


# ── Isolated plugin host: www/includes/plugin_host.py ───────────────────────
# These five stay here, unchanged: the cloudflared plugin's helper/setup-helper.sh
# (copies of it are already on routers) execs them out of this file's AST to check
# a plugin's integrity pin before it installs root code. plugin_host gets them
# through bind() further down (tools/api_server_usage.py --check keeps them here).
PLUGIN_CONFIG_FILE = "config.json"
PLUGIN_PIN_FILE = ".provenance.json"
PLUGIN_HASH_V = 2


def _plugin_hash_skip(rel, version):
    parts = rel.split("/")
    name = parts[-1]
    if name.endswith(".pyc") or "__pycache__" in parts:
        return True
    if version == 1:
        return name in (PLUGIN_CONFIG_FILE, PLUGIN_PIN_FILE)
    if len(parts) == 1:
        if name in (PLUGIN_CONFIG_FILE, PLUGIN_PIN_FILE):
            return True
        if name.startswith(("." + PLUGIN_CONFIG_FILE + ".", "." + PLUGIN_PIN_FILE + ".")) and name.endswith(".tmp"):
            return True
    return False


def _plugin_content_hash(root, version=PLUGIN_HASH_V):
    """SHA-256 over every code file (main.py, web/, plugin.json, ...) - the
    content pin. The plugin's own config.json and pin file are excluded.
    v2 (3.3.3) frames each path and content with its length (v1 simply
    concatenated them, so bytes could move between a name and a file);
    v1 is kept to verify pins written by 3.3.0-3.3.2 installs."""
    h = hashlib.sha256()
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fn in sorted(files):
            fp = os.path.join(dirpath, fn)
            rel = os.path.relpath(fp, root).replace(os.sep, "/")
            if _plugin_hash_skip(rel, version):
                continue
            try:
                with open(fp, "rb") as f:
                    data = f.read()
            except OSError:
                data = None
            if version == 1:
                h.update(rel.encode())
                if data is not None:
                    h.update(data)
                continue
            rb = rel.encode("utf-8", "surrogateescape")
            h.update(b"F" + len(rb).to_bytes(4, "big") + rb)
            if data is None:
                h.update(b"E")
            else:
                h.update(b"D" + len(data).to_bytes(8, "big") + data)
    return h.hexdigest()


# ── Dynamic DNS (3.5.3, ddns.py) ───────────────────────────────────────────
# DNS > Dynamic DNS, admin only (GET under ADMIN_GET_PREFIXES). Tokens,
# passwords and custom URLs never leave the router: the view has has_* and
# "••••<last 4>", and a field left blank on save keeps the stored value.
# /etc/tuxwall/ddns.json is written root:root 0600. tuxwall-ddns.timer does
# the regular updates; "Update now" runs one pass here, for that entry.
DDNS_UNIT = "tuxwall-ddns.service"


def ddns_get():
    if _ddns is None:
        return 503, {"ok": False, "error": "Dynamic DNS module unavailable"}
    return 200, _ddns.view()


def _ddns_kick():
    """Start the timer's service now (best effort): a saved entry is
    updated within seconds instead of at the next 5-minute run."""
    try:
        subprocess.run(["systemctl", "start", "--no-block", DDNS_UNIT], capture_output=True, timeout=10)
    except Exception:
        pass


def ddns_save(body, identity):
    if _ddns is None:
        return 503, {"ok": False, "error": "Dynamic DNS module unavailable"}
    raw = body.get("entry") if isinstance(body.get("entry"), dict) else body
    try:
        entry = _ddns.save_entry(raw)
    except KeyError:
        return 404, {"ok": False, "error": "No such Dynamic DNS entry"}
    except ValueError as exc:
        return 400, {"ok": False, "error": str(exc)}
    print("[ddns] entry %s (%s %s) saved by %s" % (entry["id"], entry["provider"], entry["hostname"],
                                                 (identity or {}).get("username", "?")), flush=True)
    if entry.get("enabled"):
        _ddns_kick()
    return 200, {"ok": True, "entry": entry}


def ddns_delete(body, identity):
    if _ddns is None:
        return 503, {"ok": False, "error": "Dynamic DNS module unavailable"}
    try:
        _ddns.delete_entry(body.get("id"))
    except KeyError:
        return 404, {"ok": False, "error": "No such Dynamic DNS entry"}
    print("[ddns] entry %s deleted by %s" % (str(body.get("id"))[:16], (identity or {}).get("username", "?")),
          flush=True)
    return 200, {"ok": True}


def ddns_update_now(body, identity):
    if _ddns is None:
        return 503, {"ok": False, "error": "Dynamic DNS module unavailable"}
    try:
        return 200, _ddns.update_now(body.get("id"))
    except KeyError:
        return 404, {"ok": False, "error": "No such Dynamic DNS entry"}
    except _ddns.Busy as exc:
        return 409, {"ok": False, "error": str(exc)}
    except ValueError as exc:
        return 400, {"ok": False, "error": str(exc)}


# --- Incidents & alerting (incident store, alert config + channels, alert types, silences, the incident checks + monitor): www/includes/alerts_glue.py 
import alerts_glue as _alg  # noqa: E402
_alg.bind(_Globals(globals()))


import plugin_host as _ph  # noqa: E402
# late-bound like the module globals the code used before the move (tests replace kea_command)
_ph.bind(PLUGIN_CONFIG_FILE, PLUGIN_PIN_FILE, PLUGIN_HASH_V, _plugin_hash_skip, _plugin_content_hash, _pa,
         lambda *a, **k: kea_command(*a, **k), _alg.INCIDENT_SEVERITY_RANK, lambda: _alg._load_incidents())

# --- Agent facts: a compact, live summary of this install for the dashboard's
# OpenCode agent (tuxwall-agent). Loaded as an "instructions" file from
# /etc/tuxwall/opencode.json so the agent knows the box before the first
# question. Checked every 5 min; the file is only rewritten when a value
# changes (every rewrite reaches open sessions as an instruction update).
# No secrets: no keys, tokens, passwords, peer configs or public addresses.
AGENT_FACTS_FILE = "/var/lib/tuxwall/agent/facts.md"
AGENT_FACTS_INTERVAL = 300
AGENT_FACTS_START_DELAY = 30
AGENT_FACTS_SERVICES = (
    "systemd-networkd", "tuxwall-nat", "ufw", "kea-dhcp4-server", "unbound", "radvd",
    "wg-quick@wg0", "crowdsec", "crowdsec-firewall-bouncer", "suricata", "opencanary",
    "tuxwall-tripwire", "tuxwall-sqm", "nginx", "tuxwall", "tuxwall-agent",
)
_AGENT_FACTS_HEADER_LINES = 4


def _af_run(args, timeout=8):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.stdout if p.returncode == 0 else ""
    except Exception:
        return ""


def _af_ago(ts, now=None):
    try:
        d = int((now or time.time()) - float(ts))
    except (TypeError, ValueError):
        return "?"
    if d < 3600:
        return "<1 h ago"
    if d < 86400:
        return "%d h ago" % (d // 3600)
    return "%d d ago" % (d // 86400)


def _af_clip(text, n):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[:n - 3].rstrip() + "..."


def _af_round(n):
    return str(n) if n < 1000 else "~{:,}".format(int(round(n, -2)))


def _af_addrs():
    """{dev: {"v4": [cidr], "v6": [cidr], "state": str}} from `ip -j addr`."""
    out = {}
    try:
        data = json.loads(_af_run(["ip", "-j", "addr", "show"]) or "[]")
    except ValueError:
        data = []
    for l in data:
        dev = l.get("ifname", "")
        if not dev or dev == "lo":
            continue
        e = out.setdefault(dev, {"v4": [], "v6": [], "state": (l.get("operstate") or "").lower()})
        for a in l.get("addr_info") or []:
            if a.get("local") and a.get("scope") == "global":
                e["v4" if a.get("family") == "inet" else "v6"].append("%s/%s" % (a["local"], a.get("prefixlen")))
    return out


def _af_v6_text(cidrs):
    ula, gua = [], 0
    for c in cidrs:
        try:
            n = ipaddress.ip_interface(c).network
        except ValueError:
            continue
        if n.is_private:
            if str(n) not in ula:
                ula.append(str(n))
        else:
            gua += 1
    parts = ula + (["GUA from ISP prefix (not shown)"] if gua else [])
    return ", ".join(parts) or "none"


def _af_v4_text(cidrs):
    out = []
    for c in cidrs:
        try:
            ip = ipaddress.ip_interface(c).ip
        except ValueError:
            continue
        out.append(c if ip.is_private else ("public (not shown)" if ip.is_global else "CGNAT/shared address"))
    return ", ".join(out) or "none"


def _af_section_system():
    lines = ["## System"]
    boot = ""
    try:
        with open("/proc/uptime") as f:
            boot = time.strftime("%Y-%m-%d %H:%M", time.localtime(time.time() - float(f.read().split()[0])))
    except (OSError, ValueError, IndexError):
        pass
    lines.append("- Host `%s`, TuxWall %s, last boot %s" % (os.uname().nodename, TUXWALL_VERSION, boot or "?"))
    dr = _af_run(["ip", "route", "show", "default"]).split()
    dr6 = _af_run(["ip", "-6", "route", "show", "default"]).split()
    lines.append("- Default route: IPv4 via dev `%s`, IPv6 via dev `%s`" % (
        dr[dr.index("dev") + 1] if "dev" in dr[:-1] else "NONE",
        dr6[dr6.index("dev") + 1] if "dev" in dr6[:-1] else "none"))
    return lines


def _af_section_interfaces():
    topo_mod = globals().get("_topology")
    addrs = _af_addrs()
    lines = ["## Interfaces and networks"]
    if topo_mod is None or not topo_mod.has_file():
        lines.append("- No /etc/tuxwall/interfaces.json role record; live addresses:")
        for dev, e in sorted(addrs.items()):
            lines.append("  - `%s` %s: IPv4 %s; IPv6 %s" % (dev, e["state"], _af_v4_text(e["v4"]),
                                                            _af_v6_text(e["v6"])))
        return lines
    t = topo_mod.load()
    inv = {i["device"]: i for i in topo_mod.inventory()}

    def link(dev):
        i = inv.get(dev)
        if not i:
            return "MISSING"
        return "up" if i.get("carrier") else "no link (%s)" % (i.get("operstate") or "down")

    lines.append("Roles from /etc/tuxwall/interfaces.json (apply_locked=%s, policy=%s):" % (
        str(_topology.apply_locked(t)).lower(), json.dumps(t.get("policy") or {})))
    w = t.get("wan") or {}
    wdev = w.get("device", "")
    lines.append("- WAN `%s` (%s): %s; IPv4 %s; IPv6 %s" % (
        wdev, w.get("mode", "?"), link(wdev), _af_v4_text((addrs.get(wdev) or {}).get("v4", [])).replace("none", "NONE"),
        _af_v6_text((addrs.get(wdev) or {}).get("v6", []))))
    for n in topo_mod.networks(t):
        dev = n.get("device", "")
        flags = []
        if n.get("vlan"):
            flags.append("VLAN %s on `%s`" % (n.get("vlan"), n.get("parent", "?")))
        if n.get("role") != "vpn":
            flags.append("DHCP %s" % ("on" if n.get("dhcp") else "off"))
            flags.append("RA %s" % ("on" if n.get("ra") else "off"))
        label = "LAN" if n.get("role") == "lan" else "%s %s \"%s\"" % (n.get("role", "").upper(), n.get("id"), n.get("name"))
        lines.append("- %s `%s`: %s; %s (subnet %s); IPv6 %s%s" % (
            label, dev, link(dev), n.get("address") or "no address", n.get("subnet") or "?",
            _af_v6_text(n.get("subnets6") or []), ("; " + ", ".join(flags)) if flags else ""))
    known = {wdev} | {n.get("device") for n in topo_mod.networks(t)}
    other = ["%s(%s)" % (d, "up" if i.get("carrier") else "down") for d, i in sorted(inv.items()) if d not in known]
    if other:
        lines.append("- Other devices (no role): %s" % ", ".join(other))
    return lines


def _af_section_policy():
    topo_mod = globals().get("_topology")
    if topo_mod is None or not hasattr(topo_mod, "current_policy"):
        return []
    p = topo_mod.current_policy()
    names = {c["id"]: c.get("name", c["id"]) for c in p.get("columns") or []}
    lines = ["## Zone policy (Interfaces > Policy matrix, derived from ufw)",
             "Defaults: " + ", ".join("%s %s" % (k, v) for k, v in (p.get("defaults") or {}).items())]
    for src, row in (p.get("cells") or {}).items():
        cells = []
        for dst, c in row.items():
            if c.get("state") == "self":
                continue
            s = c.get("state", "?")
            if c.get("exceptions"):
                s += "+%d exc" % len(c["exceptions"])
            cells.append("%s %s" % (names.get(dst, dst), s))
        lines.append("- from %s -> %s" % (names.get(src, src), ", ".join(cells)))
    for note in p.get("notes") or []:
        lines.append("- Note: %s" % note)
    return lines


def _af_section_services():
    try:
        ess = build_essential_services()
    except Exception:
        ess = None
    if ess and ess.get("units"):
        up = [r["unit"] for r in ess["units"] if r["status"] in ("running", "ok")]
        off = [r["unit"] for r in ess["units"] if r["status"] == "off"]
        bad = ["%s (%s%s)" % (r["unit"], r["status_label"], ": " + r["note"] if r.get("note") else "")
               for r in ess["units"] if not r["ok"]]
        return ["## Services (essential list, %d/%d healthy)" % (ess.get("healthy", 0), ess.get("counted", 0)),
                "- ok: %s" % (", ".join(up) or "none"),
                "- NOT ok: %s" % (", ".join(bad) or "none"),
                "- off (disabled on purpose): %s" % (", ".join(off) or "none")]
    try:  # one call; is-active exits 3 when any unit is down, stdout still lists every state
        states = subprocess.run(["systemctl", "is-active"] + list(AGENT_FACTS_SERVICES),
                                capture_output=True, text=True, timeout=10).stdout.split()
    except Exception:
        states = []
    if len(states) != len(AGENT_FACTS_SERVICES):
        states = ["active" if service_active(s) else "inactive" for s in AGENT_FACTS_SERVICES]
    up = [s for s, st in zip(AGENT_FACTS_SERVICES, states) if st == "active"]
    down = ["%s (%s)" % (s, st) for s, st in zip(AGENT_FACTS_SERVICES, states) if st != "active"]
    return ["## Services",
            "- active: %s" % (", ".join(up) or "none"),
            "- NOT active: %s" % (", ".join(down) or "none")]


def _af_section_firewall():
    lines = ["## Firewall (ufw)"]
    st = _af_run(["ufw", "status"], timeout=15)
    lines.append("- ufw: %s" % ("active" if "Status: active" in st else "INACTIVE or unknown"))
    guard = globals().get("_fw_guard")
    if guard is not None:
        ctx = _fw._fw_ctx("")
        s = guard.summary(guard.load_ruleset(ctx), ctx)
        g = s.get("groups") or {}
        lines.append("- Rules: %d (managed %d, policy %d, owner's %d); by owner: %s" % (
            sum(g.values()), g.get("managed", 0), g.get("policy", 0), g.get("yours", 0),
            ", ".join("%s %d" % kv for kv in sorted((s.get("owners") or {}).items(), key=lambda kv: -kv[1]))))
        inv = s.get("invariants") or []
        lines.append("- Guard invariants violated: %s" % (
            "; ".join(str(i.get("title") or i.get("id") or i)[:100] for i in inv[:5]) if inv else "none"))
        c = s.get("context") or {}
        hp = c.get("honeypot") or {}
        tw = c.get("tripwire") or {}
        csx = c.get("crowdsec") or {}
        if csx.get("mode") == "nftables":
            cs_desc = "nftables mode, %s hook(s), priority %s" % (
                ", ".join(csx.get("hooks") or []) or "input",
                "/".join(str((f or {}).get("priority")) for f in (csx.get("families") or {}).values()) or "?")
        else:
            cs_desc = "%s mode, chains %s" % (csx.get("mode") or "iptables",
                                               ", ".join(c.get("crowdsec_chains") or []) or "none")
        lines.append("- Deception: honeypot %s (WAN ports %s); canary %s; tripwire mode %s%s; CrowdSec bouncer: %s" % (
            "enabled" if hp.get("enabled") else "DISABLED", ", ".join(str(x) for x in hp.get("ports") or []) or "none",
            "active" if c.get("canary_active") else "NOT active", tw.get("mode", "?"),
            " (TRIPPED)" if tw.get("tripped") else "", cs_desc))
    else:
        n = len([l for l in st.splitlines() if l[:1] == "["]) or len([l for l in st.splitlines() if " ALLOW" in l or " DENY" in l])
        lines.append("- Rules: %d (ufw status)" % n)
    try:
        import canary_egress as _ce
        ok = []
        for fam, path in (("v4", "/etc/ufw/before.rules"), ("v6", "/etc/ufw/before6.rules")):
            with open(path) as f:
                ok.append(_ce.present(f.read(), fam))
        lines.append("- Canary egress containment in before*.rules: %s" % ("present (v4+v6)" if all(ok) else "MISSING"))
    except Exception:
        pass
    view = globals().get("fw_findings_view")
    if view is not None:
        code, res = view("findings", "")
        if code == 200 and res.get("ok"):
            cnt = res.get("counts") or {}
            lines.append("- Findings (Firewall > Findings): %d open - %s" % (
                len(res.get("findings") or []), ", ".join("%s %d" % (k, v) for k, v in cnt.items())))
            for f in [f for f in res.get("findings") or [] if f.get("severity") in ("critical", "high", "medium")][:8]:
                lines.append("  - [%s] %s" % (f.get("severity"), _af_clip(f.get("title"), 140)))
    snap = globals().get("_fw_snap")
    if snap is not None:
        snaps = snap.list_snaps(_fw._fw_ctx(raw=False))
        if snaps:
            m = snaps[0]
            lines.append("- Latest snapshot: `%s` (%s, %s%s); %d kept in %s" % (
                m.get("id"), m.get("time", "?"), m.get("kind", "?"),
                (": " + _af_clip(m.get("note"), 80)) if m.get("note") else "", len(snaps), snap.SNAP_DIR))
        else:
            lines.append("- Snapshots: none yet")
    return lines


def _af_section_nat():
    wan = _wan.primary_wan()
    rules = [l.strip() for l in _af_run(["iptables", "-t", "nat", "-S", "POSTROUTING"]).splitlines()
             if "MASQUERADE" in l or "SNAT" in l]
    want = "-A POSTROUTING -o %s -j MASQUERADE" % wan
    mine = [r for r in rules if r == want]
    txt = "present" if mine else "MISSING (LAN IPv4 has no internet - see the tuxwall-connectivity skill)"
    if len(mine) > 1:
        txt += " (%d copies)" % len(mine)
    # the backup line (3.6.4 failover) has its own tagged rule
    bk_want = ["-A POSTROUTING -o %s -m comment --comment tuxwall-wan-backup -j MASQUERADE" % b
               for b in _wan.backup_wans()]
    other = [r.replace("-A POSTROUTING ", "") for r in rules if r != want and r not in bk_want]
    out = ["## NAT",
           "- LAN IPv4 masquerade `%s`: %s; owned by tuxwall-nat.service "
           "(/usr/local/sbin/tuxwall-nat-ensure)" % (want, txt)]
    for w in bk_want:
        out.append("- Backup line masquerade `%s`: %s" % (w, "present" if w in rules else
                                                         "MISSING (no internet over the backup line after a failover)"))
    out.append("- Other POSTROUTING NAT rules: %s" % ("; ".join("`%s`" % r for r in other[:6]) or "none"))
    return out


def _af_section_crowdsec():
    res = _crowd._crowdsec_active_decisions()
    if not res.get("ok"):
        return ["## CrowdSec", "- decisions: unavailable (%s)" % str(res.get("error", ""))[:80]]
    decs = res.get("decisions") or []
    origins = {}
    for d in decs:
        origins[d.get("origin") or "?"] = origins.get(d.get("origin") or "?", 0) + 1
    top = sorted(origins.items(), key=lambda kv: -kv[1])[:4]
    return ["## CrowdSec",
            "- Active decisions: %s (bans %s); by origin: %s (counts rounded)" % (
                _af_round(len(decs)), _af_round(len([d for d in decs if d.get("type") == "ban"])),
                ", ".join("%s %s" % (k, _af_round(v)) for k, v in top) or "none")]


def _af_section_dhcp():
    try:
        kea = _read_kea()
    except (OSError, ValueError):
        kea = {}
    subnets = (kea.get("Dhcp4") or {}).get("subnet4") or []
    counts = {}
    resp = kea_command("lease4-get-all")
    entry = resp[0] if isinstance(resp, list) and resp else resp
    now = time.time()
    for l in ((entry or {}).get("arguments") or {}).get("leases") or []:
        if int(l.get("state", 0)) == STATE_EXPIRED:
            continue
        if int(l.get("cltt") or 0) + int(l.get("valid-lft") or 0) <= now:
            continue
        counts[l.get("subnet-id")] = counts.get(l.get("subnet-id"), 0) + 1
    lines = ["## DHCP (Kea)"]
    for s in subnets:
        pools = ", ".join(p.get("pool", "") for p in s.get("pools") or [])
        lines.append("- %s on `%s`: %d active leases, %d reservations, pool %s" % (
            s.get("subnet"), s.get("interface", "?"), counts.get(s.get("id"), 0),
            len(s.get("reservations") or []), pools or "none"))
    return lines


def _af_section_wireguard():
    dump = _wgm._wg(["show", "wg0", "dump"])
    peers = _wgm.parse_wg_dump(dump)["peers"]
    now = time.time()
    hs = [p["last_handshake"] for p in peers if p.get("last_handshake")]
    active = len([h for h in hs if now - h < 180])
    day = len([h for h in hs if now - h < 86400])
    latest = ("active now" if active else _af_ago(max(hs), now)) if hs else "never"
    return ["## WireGuard",
            "- wg0 up; %d peers; handshake <3 min: %d, <24 h: %d; latest handshake: %s" % (
                len(peers), active, day, latest)]


def _af_section_incidents():
    with _alg._INCIDENT_LOCK:
        items = _alg._load_incidents()
    now = time.time()
    active = [i for i in items if i.get("status") == "active"]
    recent = [i for i in items if i.get("status") != "active" and now - (i.get("last_seen") or 0) < 86400]
    lines = ["## Incidents (dashboard bell)",
             "- Active: %d; resolved in the last 24 h: %d" % (len(active), len(recent))]
    for i in (active + sorted(recent, key=lambda x: -(x.get("last_seen") or 0)))[:8]:
        lines.append("  - [%s, %s] %s (%s)" % (i.get("severity", "?"), i.get("status", "?"),
                                              _af_clip(i.get("title"), 110), _af_ago(i.get("last_seen"), now)))
    return lines


def build_agent_facts():
    """Markdown body (without the header) - every section fails on its own."""
    out = []
    for fn in (_af_section_system, _af_section_interfaces, _af_section_policy, _af_section_nat,
               _af_section_firewall, _af_section_services, _af_section_dhcp, _af_section_wireguard,
               _af_section_crowdsec, _af_section_incidents):
        try:
            part = fn()
        except Exception as exc:
            part = ["## %s" % fn.__name__.replace("_af_section_", "").capitalize(),
                    "- unavailable (%s)" % type(exc).__name__]
        if part:
            out.extend(part + [""])
    out.append("Detail: load a tuxwall-* skill (firewall-change, connectivity, interfaces, deception, "
               "dashboard-dev); verify with live commands before acting.")
    return "\n".join(out).rstrip() + "\n"


def write_agent_facts(force=False):
    body = build_agent_facts()
    try:
        with open(AGENT_FACTS_FILE) as f:
            old = f.read().split("\n", _AGENT_FACTS_HEADER_LINES)
        if not force and len(old) > _AGENT_FACTS_HEADER_LINES and old[-1] == body:
            return False
    except OSError:
        pass
    header = [
        "# TuxWall live facts (auto-generated)",
        "Generated by the TuxWall API (api_server.py); checked every 5 minutes, rewritten only when a value",
        "changes. Values as of %s. If a live command disagrees, the live command wins." % time.strftime("%Y-%m-%d %H:%M %Z"),
        "",
    ]
    d = os.path.dirname(AGENT_FACTS_FILE)
    os.makedirs(d, exist_ok=True)
    os.chmod(d, 0o755)
    fd, tmp = tempfile.mkstemp(prefix=".facts.", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(header) + "\n" + body)
        os.chmod(tmp, 0o644)
        os.replace(tmp, AGENT_FACTS_FILE)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return True


def _agent_facts_loop():
    time.sleep(AGENT_FACTS_START_DELAY)
    while True:
        try:
            write_agent_facts()
        except Exception as exc:
            print("[agent-facts] write failed: %r" % exc, flush=True)
        time.sleep(AGENT_FACTS_INTERVAL)


def start_agent_facts_writer():
    threading.Thread(target=_agent_facts_loop, name="agent-facts", daemon=True).start()


def _self_restart(signum, frame):
    """SIGUSR1 handler: re-exec the API process in-place to pick up code changes."""
    print("tuxwall API self-restarting...", flush=True)
    if _sec._SEC_HITS is not None and _sec._SEC_HITS.dirty:
        _sec._SEC_HITS.save()
    if _bwm._CLIENT_USAGE is not None and _bwm._CLIENT_USAGE.dirty:
        _bwm._CLIENT_USAGE.save()
    if _sqm._SQM_STATS is not None and _sqm._SQM_STATS.dirty:
        _sqm._SQM_STATS.save()
    os.execv(sys.executable, [sys.executable] + sys.argv)


def _inherited_children():
    """PIDs that are already children of this process at startup. The
    SIGUSR1 re-exec keeps the PID, so commands the previous image still
    had in flight (latency ping, systemctl, cscli, ss, unbound-control...)
    stay our children, but nothing in this image will ever wait() on them
    and they linger as zombies until the service is fully restarted."""
    me = os.getpid()
    pids = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % name, "rb") as f:
                stat = f.read()
        except OSError:
            continue
        fields = stat[stat.rfind(b")") + 2:].split()
        if len(fields) > 1 and fields[1] == str(me).encode():
            pids.append(int(name))
    return pids


def _reap_inherited(pids):
    pending = set(pids)
    while pending:
        for pid in list(pending):
            try:
                done, _status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                done = pid
            if done:
                pending.discard(pid)
        if pending:
            time.sleep(2)


def _start_inherited_reaper():
    """Reap (only) the children inherited across the re-exec. Must run
    before this image spawns anything, so every PID found belongs to the
    previous image; waiting on specific PIDs never touches subprocess's own
    children, unlike SIGCHLD=SIG_IGN or waitpid(-1)."""
    try:
        pids = _inherited_children()
    except OSError as exc:
        print("[startup] inherited child scan failed: %r" % (exc,), flush=True)
        return
    if pids:
        print("[startup] reaping %d child process(es) left by the previous image" % len(pids), flush=True)
        threading.Thread(target=_reap_inherited, args=(pids,), name="exec-reaper", daemon=True).start()


NOFILE_SOFT_TARGET = 8192


def _raise_nofile_limit():
    """Soft RLIMIT_NOFILE up to NOFILE_SOFT_TARGET (never above the hard
    limit): the unit inherits 1024, which the tarpit's 256 slots plus the
    API's own sockets and pipes came too close to. Survives the SIGUSR1
    re-exec."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = NOFILE_SOFT_TARGET if hard == resource.RLIM_INFINITY else min(hard, NOFILE_SOFT_TARGET)
        if soft != resource.RLIM_INFINITY and soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except Exception as exc:
        print("[startup] RLIMIT_NOFILE unchanged: %r" % (exc,), flush=True)


def main():
    _start_inherited_reaper()
    signal.signal(signal.SIGUSR1, _self_restart)
    _raise_nofile_limit()
    _ensure_service_reload()
    _ensure_unbound_local_actions()
    _restore_nat_on_boot()
    _dec.start_honeypot_at_boot()
    _dec.start_canary_fw_watchdog()    # canary WAN rules follow its live listeners (IPv4, 60 s)
    _com._report_worker_ensure()       # sends reports queued before a restart (persistent queue)
    threading.Thread(target=_dec._deception_never_ban_ips, name="never-ban", daemon=True).start()
    threading.Thread(target=_crowd._allowlist_cached_nets, name="allowlist", daemon=True).start()
    threading.Thread(target=_crowd.build_crowdsec, name="crowdsec-warm", daemon=True).start()   # full decision list cached before the first poll
    _sec.get_security_monitor()
    _sec.get_security_hits()           # Security > Hits over time history (10 s tick, saved every 2 min)
    _dnsa.get_dns_activity()           # Blocklists > Activity history (60 s journal + counter read, saved every 5 min)
    _bwm.start_bw_clients()            # Bandwidth > Top Downloaders per-device history (60 s sync, saved every 2 min)
    start_sqm_stats()             # Bandwidth > Traffic Shaping CAKE statistics (10 s, saved every 2 min; idle when SQM is off)
    _mon.get_system_monitor()
    _mon.get_latency_monitor()
    _mon.get_insights_history()
    _alg.start_incident_monitor()
    start_backup_scheduler()      # scheduled system backups (+ optional USB copy)
    _com.get_community_auto_worker()   # community auto-ban sync (no-op until enabled)
    _crowd.start_custom_blocklist_sync() # custom banlist file -> 1y bans, idempotent (90 s, then 6 h)
    _crowd.start_crowdsec_fw_sync()      # nftables bouncer: re-time unextended bans, Range table (2 min, then 15 min)
    _fw.start_fw_hits_sampler()       # read-only per-rule hit counters (5 min)
    start_agent_facts_writer()    # /var/lib/tuxwall/agent/facts.md for the AI agent (5 min)
    _ensure_agent_api_token()     # /etc/tuxwall/agent/api.token for the agent's read-only MCP tool
    _ph._plugin_pins_startup()        # plugin secrets 0600, pins (TOFU once for pre-3.3.3 installs)
    _devm.start_devices_wg_snapshot()   # WireGuard peers (public data) for tuxwall-devicewatch (60 s)
    _devm.start_devices_monitor()       # device quarantine sync/expiry + device alerts (60 s)
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    server.daemon_threads = True
    print(f"tuxwall API listening on http://{LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
