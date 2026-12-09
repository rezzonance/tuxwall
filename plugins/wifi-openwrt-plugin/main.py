"""OpenWrt access-point plugin for TuxWall.

Queries dumb-AP OpenWrt devices over SSH (dropbear) with a single
round-trip per AP, then renders a UniFi-compatible overview. Read-only
unless AP management is explicitly enabled in the plugin config.

  actions:
    test        -> per-AP connectivity + board summary
    overview    -> aps[] + clients[] (also answers to "refresh")
    incidents   -> offline APs, down radios, weak-signal clients
    events      -> connect/disconnect/roam timeline from hostapd logs
    rf          -> neighbour scan, channel load and recommendations
    history     -> 24 h ring buffer (clients, throughput, channel busy %)
    wlan-*      -> list / add / save / delete SSIDs across all APs
    vlan-*      -> list / add / save / delete switch VLANs across all APs
    radio-channel -> set one radio's channel (management mode only)
    ap-reboot / client-kick / radio-restart / ap-locate / fw-check
                -> per-AP actions (management mode only, confirm + audit)
    hostkey-retrust -> re-pin an AP's SSH host key after a verified change
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time

import owrt_actions as act
import owrt_stats as st
import owrt_state as ost

WEAK_SIGNAL_DBM = -75


class HostKeyChanged(RuntimeError):
    def __init__(self, host):
        self.host = host
        super().__init__(
            "SSH host key of %s changed — it no longer matches the pinned key. "
            "Verify the access point (a reinstall/reset changes the key; otherwise this may be "
            "an impersonation attempt), then use \"Re-trust host key\" on its card." % host)


def _cfg(req):
    cfg = req.get("config") or {}
    raw_hosts = str(cfg.get("hosts") or "")
    hosts, bad_hosts = [], []
    for part in re.split(r"[,\s]+", raw_hosts):
        part = part.strip().strip(";")
        if not part or part in hosts or part in bad_hosts:
            continue
        if st.HOST_RE.match(part):
            hosts.append(part)
        else:
            bad_hosts.append(part)
    try:
        port = int(str(cfg.get("port") or "22").strip() or 22)
    except ValueError:
        port = 22
    try:
        timeout = max(2, min(15, int(str(cfg.get("connect_timeout") or 6).strip() or 6)))
    except ValueError:
        timeout = 6
    return {
        "hosts": hosts,
        "bad_hosts": bad_hosts,
        "host_keys": str(cfg.get("host_keys") or ""),
        "username": str(cfg.get("username") or "root").strip() or "root",
        "port": port,
        "mode": str(cfg.get("auth_mode") or "key").strip(),
        "key": str(cfg.get("ssh_key") or ""),
        "password": str(cfg.get("password") or ""),
        "timeout": timeout,
        "manage_enabled": bool(cfg.get("manage_enabled")),
        "tx_alerts": st.alert_settings(cfg),
    }


# ── SSH transport ───────────────────────────────────────────────────────────

REMOTE_SCRIPT = r"""
echo "@@BOARD"
ubus call system board 2>/dev/null || echo '{}'
echo "@@INFO"
ubus call system info 2>/dev/null || echo '{}'
echo "@@WIRELESS"
ubus call network.wireless status 2>/dev/null || echo '{}'
echo "@@MAC"
cat /sys/class/net/br-lan/address 2>/dev/null || cat /sys/class/net/eth0/address 2>/dev/null || echo ''
echo "@@NEIGH"
ip neigh show 2>/dev/null || true
echo "@@UCIWIRELESS"
uci show wireless 2>/dev/null || true
echo "@@NPROC"
grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1
echo "@@CPUSTAT"
head -n 1 /proc/stat 2>/dev/null
echo "@@THERMAL"
for z in /sys/class/thermal/thermal_zone*; do
  [ -r "$z/temp" ] && echo "${z##*/} $(cat "$z/type" 2>/dev/null) $(cat "$z/temp" 2>/dev/null)"
done
for h in /sys/class/hwmon/hwmon*; do
  [ -r "$h/temp1_input" ] && echo "${h##*/} $(cat "$h/name" 2>/dev/null) $(cat "$h/temp1_input" 2>/dev/null)"
done
echo "@@LEDS"
for l in /sys/class/leds/*; do
  [ -r "$l/trigger" ] && echo "${l##*/} $(sed -n 's/.*\[\([^]]*\)\].*/\1/p' "$l/trigger" 2>/dev/null)"
done
echo "@@IWDEV"
iw dev 2>/dev/null
seen=' '
for d in /sys/class/net/*; do
  n=${d##*/}
  [ -d "/sys/class/net/$n/phy80211" ] || continue
  echo "@@IWINFO:$n"
  iwinfo "$n" info 2>/dev/null
  echo "@@ASSOC:$n"
  iwinfo "$n" assoclist 2>/dev/null
  echo "@@UBUSCLI:$n"
  ubus call "hostapd.$n" get_clients 2>/dev/null || echo '{}'
  echo "@@STATION:$n"
  iw dev "$n" station dump 2>/dev/null
  echo "@@IFSTAT:$n"
  cat "$d/statistics/rx_bytes" "$d/statistics/tx_bytes" 2>/dev/null
  p=$(cat "$d/phy80211/name" 2>/dev/null)
  case "$seen" in
    *" $p "*) ;;
    *) seen="$seen$p "
       echo "@@SURVEY:$n"
       iw dev "$n" survey dump 2>/dev/null | awk '/^Survey data from/{h=$0; p=0; next} /\[in use\]/{print h; p=1} p' ;;
  esac
done
echo "@@NOW"
date '+%Y-%m-%d %H:%M:%S' 2>/dev/null
echo "@@HOSTAPDLOG"
logread 2>/dev/null | grep -E 'AP-STA-(CONNECTED|DISCONNECTED)' | tail -n 500 || true
echo "@@DONE"
"""

USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}\Z")


def _ssh_argv(cfg, dest, known_hosts, pinned, key_path=""):
    if not USER_RE.match(cfg["username"]):
        raise RuntimeError("invalid SSH username")
    argv = [
        "/usr/bin/ssh",
        "-F", "/dev/null",
        "-p", str(cfg["port"]),
        "-o", "ConnectTimeout=%d" % cfg["timeout"],
        "-o", "UserKnownHostsFile=%s" % known_hosts,
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "HostKeyAlias=%s" % dest,
        "-o", "UpdateHostKeys=no",
        "-o", "StrictHostKeyChecking=%s" % ("yes" if pinned else "accept-new"),
        "-o", "LogLevel=ERROR",
    ]
    target = "%s@%s" % (cfg["username"], dest)
    if cfg["mode"] == "password":
        if not os.path.exists("/usr/bin/sshpass"):
            raise RuntimeError("password auth selected but /usr/bin/sshpass is not installed")
        if not cfg["password"]:
            raise RuntimeError("SSH password is not configured")
        # -e: the password comes from SSHPASS in sshpass's own environment
        # (_ssh_env), never from argv - a command line is readable by every
        # local user, an environment only by the same uid and root
        return ["/usr/bin/sshpass", "-e"] + argv + [target]
    if not cfg["key"]:
        raise RuntimeError("SSH private key is not configured")
    argv += ["-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"]
    if key_path:
        argv += ["-i", key_path]
    return argv + [target]


def _ssh_env(cfg):
    """Environment for the ssh child: SSHPASS only in password mode."""
    if cfg.get("mode") != "password":
        return None
    env = dict(os.environ)
    env["SSHPASS"] = cfg.get("password") or ""
    return env


def _host_key_failure(stderr):
    s = stderr or ""
    return ("Host key verification failed" in s or "IDENTIFICATION HAS CHANGED" in s
            or "host key for" in s.lower() and "has changed" in s.lower())


def _collect_host(cfg, dest, key_path, script=None, extra_timeout=10):
    """One SSH round-trip with the AP's host key pinned. Hosts without a pin
    are trusted on first use and their key is recorded (owrt_state)."""
    pins = ost.effective_pins(cfg.get("host_keys"))
    pinned = (pins.get(dest) or {}).get("keys") or []
    workdir = tempfile.mkdtemp(prefix="tuxwall-openwrt-")
    known_hosts = os.path.join(workdir, "known_hosts")
    try:
        fd = os.open(known_hosts, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            for ktype, b64 in pinned:
                f.write("%s %s %s\n" % (dest, ktype, b64))
        argv = _ssh_argv(cfg, dest, known_hosts, bool(pinned), key_path)
        proc = subprocess.run(
            argv, input=script or REMOTE_SCRIPT, capture_output=True, text=True,
            timeout=cfg["timeout"] + extra_timeout, env=_ssh_env(cfg),
        )
        learned = []
        if proc.returncode == 0 and not pinned:
            try:
                with open(known_hosts) as f:
                    learned = ost.parse_pins(f.read()).get(dest) or []
            except OSError:
                learned = []
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    if proc.returncode != 0:
        if _host_key_failure(proc.stderr):
            raise HostKeyChanged(dest)
        err = (proc.stderr or "").strip().splitlines()
        raise RuntimeError(err[-1] if err else "ssh exited %s" % proc.returncode)
    if learned:
        ost.record_pin(dest, learned)
    return proc.stdout


class _KeyFile:
    """The configured private key in a 0600 file inside a 0700 temp dir,
    removed on exit. Yields "" in password mode."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.dir = None

    def __enter__(self):
        if self.cfg["mode"] != "key":
            return ""
        if not self.cfg["key"]:
            raise RuntimeError("SSH private key is not configured")
        key_text = self.cfg["key"].replace("\\n", "\n")
        if "PRIVATE KEY" not in key_text:
            raise RuntimeError("The configured SSH key does not look like an OpenSSH private key")
        self.dir = tempfile.mkdtemp(prefix="tuxwall-openwrt-key-")
        path = os.path.join(self.dir, "id")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(key_text if key_text.endswith("\n") else key_text + "\n")
        return path

    def __exit__(self, *exc):
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
        return False


def _parallel(cfg, hosts, fn, join_timeout):
    """Run fn(dest, key_path) per host in parallel -> {host: result|Exception}."""
    results = {}
    with _KeyFile(cfg) as key_path:
        def worker(dest):
            try:
                results[dest] = fn(dest, key_path)
            except Exception as exc:
                results[dest] = exc

        threads = [threading.Thread(target=worker, args=(h,)) for h in hosts]
        for t in threads:
            t.start()
        for t in threads:
            t.join(join_timeout)
    return results


REMOTE_UCI_SCRIPT = """echo "@@BOARD"
ubus call system board 2>/dev/null || echo '{}'
echo "@@UCIWIRELESS"
uci show wireless 2>/dev/null || true
echo "@@UCINETWORK"
uci show network 2>/dev/null || true
echo "@@UCIDHCP"
uci show dhcp 2>/dev/null || true
echo "@@DONE"
"""


def _gather(cfg, script=None, hosts=None):
    """SSH to every configured AP in parallel. Returns {host: text|Error}."""
    if not cfg["hosts"]:
        raise RuntimeError("No access points configured — add IPs under plugin settings")
    return _parallel(cfg, hosts or cfg["hosts"],
                     lambda dest, key_path: _collect_host(cfg, dest, key_path, script=script),
                     max(5, cfg["timeout"] + 12))


def _mgmt_context(cfg):
    """Lightweight per-AP context for management actions."""
    results = _gather(cfg, script=REMOTE_UCI_SCRIPT)
    out = []
    for host in cfg["hosts"]:
        res = results.get(host)
        if isinstance(res, Exception) or res is None:
            out.append({"host": host, "error": str(res) if res else "no response"})
            continue
        sec = _sections(res)
        board = _json(sec.get("@@BOARD", "{}"))
        out.append({
            "host": host,
            "name": board.get("hostname") or host,
            "wmap": _wireless_map(sec.get("@@UCIWIRELESS", "")),
            "nmap": _network_map(sec.get("@@UCINETWORK", "")),
            "dmap": _dhcp_map(sec.get("@@UCIDHCP", "")),
        })
    return out


UCI_NET_LINE = re.compile(r"^[a-z]+\.([^.]+)\.([a-zA-Z0-9_]+)='([^']*)'")


def _uci_sections(text):
    sections = {}
    for line in (text or "").splitlines():
        m = UCI_NET_LINE.match(line.strip())
        if not m:
            continue
        # list options render as repeated quoted values — keep the first
        sections.setdefault(m.group(1), {}).setdefault(m.group(2), m.group(3))
    return sections


def _network_map(text):
    """uci show network -> switch vlans, bridges, interfaces."""
    sections = _uci_sections(text)
    switch = ""
    vlans, physical_ports, cpu_port = [], [], ""
    for name, opts in sections.items():
        if (name.startswith("@switch") or name.startswith("switch")) \
                and not name.startswith("@switch_vlan") and not name.startswith("switch_vlan"):
            switch = switch or opts.get("name") or name.split("[")[0].lstrip("@")
        if name.startswith("@switch_vlan") or name.startswith("switch_vlan"):
            switch = switch or opts.get("device") or ""
            vid = opts.get("vid") or opts.get("vlan") or ""
            ports = (opts.get("ports") or "").split()
            for p in ports:
                if p.endswith("t") and len(p) <= 3:
                    cpu_port = cpu_port or p
                elif p.isdigit():
                    physical_ports.append(p)
            vlans.append({"section": name, "vlan": str(vid), "ports": ports,
                          "description": opts.get("description") or ""})
    bridges, interfaces = {}, {}
    for name, opts in sections.items():
        if opts.get("type") == "bridge":
            bridges[opts.get("name") or name] = {"section": name,
                                                 "ports": (opts.get("ports") or "").split()}
    for name, opts in sections.items():
        if "device" in opts and "proto" in opts and not name.startswith("@"):
            interfaces[name] = {"device": opts.get("device") or "",
                                "proto": opts.get("proto") or ""}
    return {"switch": switch, "vlans": vlans, "bridges": bridges,
            "interfaces": interfaces, "physical_ports": sorted(set(physical_ports)),
            "cpu_port": cpu_port}


def _dhcp_map(text):
    sections = _uci_sections(text)
    out = {}
    for name, opts in sections.items():
        iface = opts.get("interface")
        if iface and not name.startswith("@"):
            out[iface] = {"section": name, "ignore": opts.get("ignore") == "1",
                          "ra": opts.get("ra") or "", "dhcpv6": opts.get("dhcpv6") or ""}
    return out


def _apply_script(cfg, scripts_by_host, extra_timeout=10):
    """Run one write script per AP (in parallel). A script must print
    @@APPLIED on success; anything else is reported as that AP's error."""
    def run(dest, key_path):
        try:
            out = _collect_host(cfg, dest, key_path, script=scripts_by_host[dest],
                                extra_timeout=extra_timeout)
        except Exception as exc:
            return {"ok": False, "error": str(exc)[:300]}
        if "@@APPLIED" in out:
            return {"ok": True}
        lines = [l for l in out.strip().splitlines() if l.strip()]
        err = next((l[6:].strip() for l in lines if l.startswith("@@ERR")), None)
        return {"ok": False, "error": (err or (lines or ["no output"])[-1])[:300]}

    res = _parallel(cfg, list(scripts_by_host), run, max(10, cfg["timeout"] + extra_timeout + 5))
    return {h: (r if isinstance(r, dict) else {"ok": False, "error": str(r)[:300]})
            for h, r in res.items()}


def _apply_network(cfg, commands_by_host):
    """Apply network + dhcp config, with a detached reload so the SSH session
    confirms cleanly before the network stack restarts."""
    tail = "\nuci commit network\nuci commit dhcp\n%s\necho @@APPLIED\n" % act.detach(
        "sleep 1; service network restart")
    return _apply_script(cfg, {h: "\n".join(c) + tail for h, c in commands_by_host.items()},
                         extra_timeout=15)


# ── RF environment scan (on-demand) ─────────────────────────────────────────
#
# Scanning takes the radio off-channel for a couple of seconds, so this is a
# separate, user-triggered round-trip — never part of the periodic overview.
# 5GHz scans can fail on live AP interfaces ("Scan aborted by kernel"),
# which is common on mac80211 builds while serving clients; we retry and
# report the gap instead of failing the whole action.

REMOTE_RF_SCRIPT = r"""
echo "@@WIRELESS"
ubus call network.wireless status 2>/dev/null || echo '{}'
first5=''; first2=''
for d in /sys/class/net/*; do
  n=${d##*/}
  [ -d "/sys/class/net/$n/phy80211" ] || continue
  b=${n%%-*}
  if [ "$b" = "phy0" ]; then
    [ -z "$first5" ] && first5=$n
  else
    [ -z "$first2" ] && first2=$n
  fi
done
do_scan() {
  n=$1; out=$2; t=1
  while [ $t -le 2 ]; do
    o=$(iwinfo "$n" scan 2>/dev/null)
    if [ -n "$o" ] && printf '%s\n' "$o" | grep -q 'Cell'; then
      { echo "@@SCAN:$n"; printf '%s\n' "$o"; } > "$out"
      return
    fi
    t=$((t + 1))
  done
  echo "@@SCANFAIL:$n" > "$out"
}
f5=$(mktemp 2>/dev/null) || f5=/tmp/_rf5
f2=$(mktemp 2>/dev/null) || f2=/tmp/_rf2
: > "$f5"; : > "$f2"
[ -n "$first5" ] && do_scan "$first5" "$f5" &
[ -n "$first2" ] && do_scan "$first2" "$f2" &
wait
cat "$f5" "$f2"
rm -f "$f5" "$f2"
echo "@@DONE"
"""


def _rf_gather(cfg):
    return _parallel(cfg, cfg["hosts"],
                     lambda dest, key_path: _collect_host(cfg, dest, key_path, script=REMOTE_RF_SCRIPT,
                                                          extra_timeout=25),
                     max(10, cfg["timeout"] + 30))


SCAN_CELL = re.compile(r"^Cell\s+\d+\s+-\s+Address:\s*([0-9A-Fa-f:]{17})", re.IGNORECASE)
SCAN_SSID = re.compile(r'^\s*ESSID:\s*"(.*)"', re.IGNORECASE)
SCAN_SIGNAL = re.compile(r"^\s*Signal:\s*(-?\d+)\s*dBm", re.IGNORECASE)
# Channel appears inline on the "Mode: ... Channel: N" line, before the
# HT Operation block repeats it as "Primary Channel" — take first match only.
SCAN_CHAN = re.compile(r"Channel:\s*(\d+)", re.IGNORECASE)
SCAN_SEC_OFFSET = re.compile(r"^\s*Secondary Channel Offset:\s*(\S+)", re.IGNORECASE)
SCAN_WIDTH = re.compile(r"^\s*Channel Width:\s*(\d+)\s*MHz", re.IGNORECASE)


def _parse_scan(text):
    cells = []
    cur = None
    for line in text.splitlines():
        m = SCAN_CELL.match(line)
        if m:
            cur = {"bssid": m.group(1).upper(), "ssid": "", "signal": None,
                   "channel": None, "width": 20, "sec_offset": ""}
            cells.append(cur)
            continue
        if cur is None:
            continue
        m = SCAN_SSID.match(line)
        if m:
            cur["ssid"] = m.group(1)
            continue
        m = SCAN_SIGNAL.match(line)
        if m:
            cur["signal"] = int(m.group(1))
            continue
        if cur["channel"] is None:
            m = SCAN_CHAN.search(line)
            if m:
                cur["channel"] = int(m.group(1))
                continue
        m = SCAN_SEC_OFFSET.match(line)
        if m:
            cur["sec_offset"] = m.group(1).lower()
            continue
        m = SCAN_WIDTH.match(line)
        if m and cur["width"] < int(m.group(1)):
            cur["width"] = int(m.group(1))
    return [c for c in cells if c["channel"] is not None]


def _channels_affected(cell):
    """Channels a cell pollutes given its width and secondary offset."""
    ch, w = cell["channel"], cell["width"]
    if w >= 80:
        return [ch, ch + 4, ch + 8, ch + 12]
    if w >= 40:
        if cell["sec_offset"] == "below":
            return [ch - 4, ch]
        if cell["sec_offset"] == "above":
            return [ch, ch + 4]
        return [ch - 4, ch, ch + 4]
    return [ch]


def _penalty(cells):
    """Weighted interference score per channel. Strong neighbors hurt more."""
    out = {}
    for cell in cells:
        if cell["signal"] is None:
            continue
        weight = max(0.0, (cell["signal"] + 90) / 10.0)
        for ch in _channels_affected(cell):
            out[ch] = round(out.get(ch, 0.0) + weight, 1)
    return out


BAND_CHANNELS = {
    "2g": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
    "5g": [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112,
           116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161],
}
DFS_CHANNELS = set(range(52, 145))
CANDIDATES = {"2g": [1, 6, 11],
              "5g": [36, 44, 52, 100, 149, 157]}


def _ours_channels(ch, htmode):
    """Channels our own radio occupies, expanded by its width."""
    ht = str(htmode or "")
    try:
        ch = int(ch)
    except (TypeError, ValueError):
        return []
    if "80" in ht:
        return [ch, ch + 4, ch + 8, ch + 12]
    if "40" in ht:
        return [ch - 4, ch, ch + 4]
    return [ch]


def _recommend(band, penalty, ours):
    """Least-interference candidate channel, excluding channels we already use.

    Prefers non-DFS channels; falls back to DFS only when the best non-DFS
    option is heavily polluted (score >= 15 and DFS is far cleaner).
    """
    options = []
    for ch in CANDIDATES.get(band, []):
        if ch in ours:
            continue
        options.append({"channel": ch, "score": penalty.get(ch, 0.0),
                        "dfs": ch in DFS_CHANNELS})
    non_dfs = [o for o in options if not o["dfs"]]
    dfs = [o for o in options if o["dfs"]]
    note = ""
    if non_dfs:
        best = min(non_dfs, key=lambda o: o["score"])
        if best["score"] >= 15 and dfs:
            best_dfs = min(dfs, key=lambda o: o["score"])
            if best_dfs["score"] < best["score"] * 0.25:
                best = best_dfs
                note = "DFS channel — expect a 1-10 min radar check when switching."
    elif dfs:
        best = min(dfs, key=lambda o: o["score"])
        note = "Only DFS channels remain free — expect a 1-10 min radar check when switching."
    else:
        best = None
    alternatives = sorted(options, key=lambda o: o["score"])[:3]
    return {"channel": best["channel"] if best else None,
            "score": best["score"] if best else None,
            "dfs": bool(best and best["dfs"]), "note": note,
            "alternatives": alternatives}


def _band_of_iface(ifname, band_map=None):
    """Band for a VAP interface. Prefer the AP's own radio config (phy0 is
    2.4GHz on some platforms and 5GHz on others - the prefix alone has
    produced swapped bands in the field); fall back to the prefix heuristic
    only when the map has no entry."""
    if band_map and ifname in band_map:
        return band_map[ifname]
    return "5g" if ifname.startswith("phy0") else "2g"


def _rf(cfg):
    results = _rf_gather(cfg)
    # pass 1: our own channels per band, across all APs
    ours_by_band = {}
    parsed = {}
    for host in cfg["hosts"]:
        res = results.get(host)
        if isinstance(res, Exception) or res is None:
            parsed[host] = None
            continue
        sec = _sections(res)
        parsed[host] = sec
        wireless = _json(sec.get("@@WIRELESS", "{}"))
        ifname_band = {}
        for _rn, _rd in (wireless or {}).items():
            _b = _band_for((_rd or {}).get("config") or {})
            for _if in (_rd or {}).get("interfaces") or []:
                if _if.get("ifname"):
                    ifname_band[_if["ifname"]] = _b
        for radio_name, radio in sorted(wireless.items()):
            radio_cfg = radio.get("config") or {}
            band = _band_for(radio_cfg)
            ch = radio_cfg.get("channel")
            if ch:
                try:
                    for c in _ours_channels(int(str(ch)), radio_cfg.get("htmode")):
                        ours_by_band.setdefault(band, set()).add(c)
                except ValueError:
                    pass

    # pass 2: build the per-AP report
    report = []
    for host in cfg["hosts"]:
        sec = parsed.get(host)
        entry = {"ap": host, "bands": [], "scan_errors": []}
        if sec is None:
            res = results.get(host)
            entry["scan_errors"] = [{"band": "", "error": str(res) if res else "no response"}]
            report.append(entry)
            continue
        for key, text in sorted(sec.items()):
            if key.startswith("@@SCANFAIL:"):
                entry["scan_errors"].append({
                    "band": _band_of_iface(key.split(":", 1)[1], ifname_band),
                    "error": "scan failed after 3 attempts (common on live 5GHz AP interfaces)",
                })
            elif key.startswith("@@SCAN:"):
                ifname = key.split(":", 1)[1]
                band = _band_of_iface(ifname, ifname_band)
                cells = _parse_scan(text)
                pen = _penalty(cells)
                ours = ours_by_band.setdefault(band, set())
                entry["bands"].append({
                    "band": band,
                    "ifname": ifname,
                    "cells": cells,
                    "channels": [
                        {"channel": ch,
                         "score": pen.get(ch, 0.0),
                         "networks": sorted(
                             (c for c in cells if ch in _channels_affected(c)),
                             key=lambda c: c["signal"] or 0, reverse=True)[:6],
                         "ours": ch in ours}
                        for ch in BAND_CHANNELS.get(band, [])
                    ],
                    "recommendation": _recommend(band, pen, ours),
                })
        report.append(entry)
    return {"ok": True, "aps": report, "note": "Scans take each radio off-channel for a couple of seconds."}


# ── Remote output parsing ───────────────────────────────────────────────────

SECTION_RE = re.compile(r"^@@[A-Z]+(?::\S+)?$")


def _sections(text):
    out = {}
    cur = "@@HEADER"
    for line in text.splitlines():
        if SECTION_RE.match(line):
            cur = line
            out.setdefault(cur, [])
            continue
        out.setdefault(cur, []).append(line)
    body = {k: "\n".join(v).strip() for k, v in out.items()}
    # keep marker-only sections (e.g. @@SCANFAIL) — they carry meaning
    return {k: v for k, v in body.items()
            if v or (k != "@@HEADER" and SECTION_RE.match(k))}


def _json(text, default=None):
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else (default if default is not None else {})
    except ValueError:
        return default if default is not None else {}


ASSOC_HEAD = re.compile(
    r"^([0-9A-Fa-f:]{17})\s+(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm", re.IGNORECASE)
ASSOC_RATE = re.compile(r"^\s*(RX|TX):\s*([0-9.]+)\s*MBit/s", re.IGNORECASE)
IWINFO_CHAN = re.compile(r"^\s*Channel:\s*(\d+)", re.MULTILINE)
IWINFO_TXPWR = re.compile(r"^\s*Tx-Power:\s*([0-9.]+)\s*dBm", re.MULTILINE)
IWINFO_BSSID = re.compile(r"^\s*Access Point:\s*([0-9A-Fa-f:]{17})", re.MULTILINE | re.IGNORECASE)


def _parse_assoc(text):
    clients = {}
    current = None
    for line in text.splitlines():
        m = ASSOC_HEAD.match(line)
        if m:
            current = m.group(1).upper()
            clients[current] = {"signal": int(m.group(2))}
            continue
        if current:
            r = ASSOC_RATE.match(line)
            if r:
                clients[current]["rx_rate" if r.group(1).lower() == "rx" else "tx_rate"] = \
                    round(float(r.group(2)), 1)
    return clients


def _parse_neigh(text):
    """MAC -> most recent reachable/any IPv4 from the AP's neighbor table."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[1] != "dev":
            continue
        try:
            ip = parts[0]
        except ValueError:
            continue
        if ":" in ip or "." not in ip:
            continue
        mac = ""
        llidx = None
        for i, p in enumerate(parts):
            if p == "lladdr" and i + 1 < len(parts):
                llidx = i + 1
        if llidx:
            mac = parts[llidx].upper()
        if mac:
            out[mac] = ip
    return out


def _local_arp():
    """MAC -> IP from the firewall's own ARP table (world-readable).

    Covers both VLANs and is fresher than the APs' bridge neighbor tables,
    which only learn entries for hosts the AP itself talks to.
    """
    out = {}
    try:
        with open("/proc/net/arp") as f:
            lines = f.read().splitlines()[1:]
    except OSError:
        return out
    for line in lines:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip, flags, mac = parts[0], parts[2], parts[3]
        if flags != "0x2" or not mac or mac == "00:00:00:00:00:00":
            continue
        if "." not in ip:
            continue
        out[mac.upper()] = ip
    return out


def _reverse_names(ips):
    """Reverse-DNS via unbound on the firewall, parallel with a hard deadline.

    Sequential lookups cost ~0.3s per client and pushed the whole overview
    dangerously close to the plugin worker's 20s budget — so resolve in a
    small thread pool and give up gracefully past the deadline.
    """
    names = {}
    unique = sorted({ip for ip in ips if ip})
    if not unique:
        return names

    def lookup(ip):
        try:
            proc = subprocess.run(
                ["/usr/bin/dig", "+short", "+time=1", "+tries=1", "-x", ip, "@127.0.0.1"],
                capture_output=True, text=True, timeout=2,
            )
            for line in (proc.stdout or "").splitlines():
                line = line.strip().rstrip(".")
                if line and not line.isdigit() and ";" not in line:
                    return ip, (line.split(".")[0] if "." in line else line)
        except Exception:
            pass
        return ip, None

    try:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=10) as pool:
            for ip, name in pool.map(lookup, unique):
                if name:
                    names[ip] = name
    except Exception:
        pass
    return names


def _uptime(seconds):
    if not seconds:
        return "—"
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return "—"
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, _ = divmod(s, 60)
    if d:
        return "%dd %dh" % (d, h)
    if h:
        return "%dh %dm" % (h, m)
    return "%dm" % m


def _band_for(radio_cfg):
    band = str((radio_cfg or {}).get("band") or "")
    if band:
        return band
    ht = str((radio_cfg or {}).get("htmode") or "")
    return "5g" if ht.startswith("VHT") or (ht.startswith("HE") and "80" in ht) else "2g"


def _width_for(radio_cfg):
    ht = str((radio_cfg or {}).get("htmode") or "")
    m = re.search(r"(?:VHT|HE|EHT)?(\d+)$", ht)
    return (m.group(1) + " MHz") if m else ht or ""


IWINFO_NOISE = re.compile(r"Noise:\s*(-?\d+)\s*dBm")


def _ifstat(text):
    vals = [int(x) for x in (text or "").split() if x.isdigit()]
    return (vals[0], vals[1]) if len(vals) >= 2 else (None, None)


def _build_ap(host, text):
    sec = _sections(text)
    board = _json(sec.get("@@BOARD", "{}"))
    info = _json(sec.get("@@INFO", "{}"))
    wireless = _json(sec.get("@@WIRELESS", "{}"))
    mac = (sec.get("@@MAC") or "").strip().upper()
    neigh = _parse_neigh(sec.get("@@NEIGH", ""))
    iwdev = st.parse_iw_dev(sec.get("@@IWDEV", ""))
    sensors = st.parse_thermal(sec.get("@@THERMAL", ""))
    leds = st.parse_leds(sec.get("@@LEDS", ""))
    health = st.health(info, board, (sec.get("@@NPROC") or "").strip() or None, sensors)
    load = health["load"]

    ap = {
        "name": board.get("hostname") or host,
        "model": board.get("model") or "OpenWrt device",
        "ip": host,
        "mac": mac,
        "serial": "",
        "state": 1,
        "uptime": _uptime(info.get("uptime")),
        "uptime_seconds": int(info.get("uptime") or 0),
        "version": (board.get("release") or {}).get("version") or "",
        "clients": 0,
        "tx_bytes": None, "rx_bytes": None,
        "cpu": None, "mem": health["mem_pct"],
        "load": load,
        "health": health,
        "leds": [l["name"] for l in leds][:32],
        "locate_led": st.pick_led(leds),
        "radios": [],
        "vaps": [],
        "uplink": {"type": "wired", "up": True},
        "errors": [],
    }
    ap_rx = ap_tx = None
    clients = {}

    for radio_name in sorted(wireless.keys()):
        radio = wireless[radio_name] or {}
        radio_cfg = radio.get("config") or {}
        band = _band_for(radio_cfg)
        radio_clients = 0
        radio_tx_power = None
        noise = None
        live = None
        survey = None
        r_rx = r_tx = None
        for iface in radio.get("interfaces") or []:
            ifname = iface.get("ifname") or ""
            if not ifname:
                continue
            iface_cfg = iface.get("config") or {}
            iw_txt = sec.get("@@IWINFO:" + ifname, "")
            txp = IWINFO_TXPWR.search(iw_txt)
            if txp:
                radio_tx_power = txp.group(1)
            nm = IWINFO_NOISE.search(iw_txt)
            if nm and noise is None and int(nm.group(1)) < 0:
                noise = int(nm.group(1))
            if live is None and iwdev.get(ifname, {}).get("freq"):
                live = iwdev[ifname]
            if survey is None and ("@@SURVEY:" + ifname) in sec:
                survey = st.survey_in_use(sec.get("@@SURVEY:" + ifname, ""))
            irx, itx = _ifstat(sec.get("@@IFSTAT:" + ifname))
            if irx is not None:
                r_rx, r_tx = (r_rx or 0) + irx, (r_tx or 0) + itx
            stations = st.parse_station_dump(sec.get("@@STATION:" + ifname, ""))
            assoc = _parse_assoc(sec.get("@@ASSOC:" + ifname, ""))
            ubus_cli = _json(sec.get("@@UBUSCLI:" + ifname, "{}")).get("clients") or {}
            merged = {}
            for cmac, cdata in ubus_cli.items():
                cmac = str(cmac).upper()
                entry = dict(cdata) if isinstance(cdata, dict) else {}
                merged[cmac] = entry
            for cmac, cdata in assoc.items():
                merged.setdefault(cmac, {}).update(cdata)
            for cmac in stations:
                merged.setdefault(cmac, {})
            for cmac, entry in merged.items():
                if entry.get("assoc") is False:
                    continue
                sta = stations.get(cmac) or {}
                row = clients.get(cmac) or {"mac": cmac, "ap": ap["name"], "ap_mac": mac}
                sig = entry.get("signal", entry.get("sig"))
                if not isinstance(sig, (int, float)):
                    sig = sta.get("signal")
                if isinstance(sig, (int, float)):
                    row["signal"] = int(abs(float(sig)) * -1) if float(sig) > 0 else int(sig)
                if sta.get("signal_avg") is not None:
                    row["signal_avg"] = sta["signal_avg"]
                txb, rxb = sta.get("tx_bitrate"), sta.get("rx_bitrate")
                if entry.get("rx_rate") is not None:
                    row.setdefault("rx_rate", entry["rx_rate"])
                elif rxb and rxb.get("mbps") is not None:
                    row.setdefault("rx_rate", rxb["mbps"])
                if entry.get("tx_rate") is not None:
                    row.setdefault("tx_rate", entry["tx_rate"])
                elif txb and txb.get("mbps") is not None:
                    row.setdefault("tx_rate", txb["mbps"])
                if entry.get("connected_time"):
                    row["connected_time"] = int(entry["connected_time"])
                elif sta.get("connected_s"):
                    row["connected_time"] = sta["connected_s"]
                row["tx_phy"] = txb
                row["rx_phy"] = rxb
                row["inactive_ms"] = sta.get("inactive_ms")
                row["standard"] = st.wifi_standard(entry, txb, rxb)
                row["_sta"] = {k: sta.get(k) for k in ("tx_packets", "tx_failed", "tx_retries")}
                row["_hk"] = host
                row["_radio"] = radio_name
                row["ssid"] = iface_cfg.get("ssid") or row.get("ssid") or ""
                row["ifname"] = ifname
                row["network"] = (iface_cfg.get("network") or [""])[0] if iface_cfg.get("network") else ""
                row["band"] = band
                row["ap"] = ap["name"]
                row["ap_ip"] = host
                clients[cmac] = row
                radio_clients += 1
            ap["vaps"].append({
                "ssid": iface_cfg.get("ssid") or ifname,
                "ifname": ifname,
                "network": row_network(iface_cfg),
                "bssid": (IWINFO_BSSID.search(iw_txt).group(1).upper()
                          if IWINFO_BSSID.search(iw_txt) else ""),
                "channel": (str(iwdev[ifname]["channel"]) if iwdev.get(ifname, {}).get("channel")
                            else str(radio_cfg.get("channel") or "")),
                "clients": len([m for m, e in merged.items() if e.get("assoc") is not False]),
                "up": bool(radio.get("up")),
            })
        if survey and survey.get("noise") is not None:
            noise = survey["noise"]
        if r_rx is not None:
            ap_rx, ap_tx = (ap_rx or 0) + r_rx, (ap_tx or 0) + r_tx
        ap["radios"].append({
            "name": radio_name,
            "radio": band,
            "channel": str((live or {}).get("channel") or radio_cfg.get("channel") or ""),
            "channel_cfg": str(radio_cfg.get("channel") or ""),
            "freq": (live or {}).get("freq"),
            "center1": (live or {}).get("center1"),
            "width_mhz": (live or {}).get("width"),
            "width": ("%d MHz" % live["width"]) if live and live.get("width") else _width_for(radio_cfg),
            "htmode": str(radio_cfg.get("htmode") or ""),
            "phy": (live or {}).get("phy"),
            "tx_power": radio_tx_power or (("%g" % live["txpower"]) if live and live.get("txpower") else None),
            "noise": noise,
            "clients": radio_clients,
            "up": bool(radio.get("up")),
            # switched off in /etc/config/wireless: "off", not "down"
            "disabled": bool(radio.get("disabled")) or str(radio_cfg.get("disabled")) in ("1", "True", "true"),
            "busy": None, "airtime": None, "hint": "",
            "_survey": survey,
            "_bytes": (r_rx, r_tx),
        })

    ap["clients"] = len(clients)
    ap["rx_bytes"], ap["tx_bytes"] = ap_rx, ap_tx
    for row in clients.values():
        row["ip"] = neigh.get(row["mac"], "")
    ap["_cpustat"] = st.parse_proc_stat((sec.get("@@CPUSTAT") or "").strip())
    ap["_clients_raw"] = clients
    ap["_neigh"] = neigh
    ap["_log"] = sec.get("@@HOSTAPDLOG", "")
    ap["_now"] = (sec.get("@@NOW") or "").strip()
    ap["_uci_wireless"] = sec.get("@@UCIWIRELESS", "")
    return ap


def row_network(iface_cfg):
    net = iface_cfg.get("network") or []
    return net[0] if isinstance(net, list) and net else (net or "")


# ── Config parity & flap detection ──────────────────────────────────────────

UCI_LINE = re.compile(r"^wireless\.([^.]+)\.([a-zA-Z0-9_]+)='(.*)'$")


def _normalize_wireless(text):
    """`uci show wireless` -> {radios: {...}, ssids: {band: {...}}} (no secrets)."""
    radios, ifaces = {}, {}
    for line in (text or "").splitlines():
        m = UCI_LINE.match(line.strip())
        if not m:
            continue
        section, opt, value = m.group(1), m.group(2), m.group(3)
        if section.startswith("radio") or section.startswith("@wifi-device"):
            radios.setdefault(section, {})[opt] = value
        elif section != "globals":
            ifaces.setdefault(section, {})[opt] = value
    out_radios = {}
    for name, opts in radios.items():
        band = opts.get("band") or ("5g" if "VHT" in opts.get("htmode", "") else "2g")
        out_radios[band] = {"htmode": opts.get("htmode") or "", "disabled": opts.get("disabled") or "0"}
    out_ssids = {}
    for name, opts in ifaces.items():
        ssid = opts.get("ssid")
        if not ssid:
            continue
        band = "5g" if opts.get("device", "").endswith("0") or "radio0" in opts.get("device", "") else "2g"
        out_ssids.setdefault(band, {})[ssid] = {
            "mode": opts.get("mode") or "ap",
            "encryption": opts.get("encryption") or "",
            "network": (opts.get("network") or "").split(" ")[0],
            "disabled": opts.get("disabled") or "0",
            "key": opts.get("key") or "",
        }
    return {"radios": out_radios, "ssids": out_ssids}


def _parity(uci_by_ap):
    """Compare normalized wireless configs across APs. Never returns keys."""
    if len(uci_by_ap) < 2:
        return {"match": True, "mismatches": [], "compared": len(uci_by_ap)}
    norms = {ap: _normalize_wireless(text) for ap, text in uci_by_ap.items()}
    names = list(norms)
    ref = norms[names[0]]
    mismatches = []

    all_ssids = {}
    for ap, n in norms.items():
        for band, ssids in n["ssids"].items():
            for ssid in ssids:
                all_ssids.setdefault((band, ssid), []).append(ap)
    for (band, ssid), aps in sorted(all_ssids.items()):
        if len(aps) < len(names):
            missing = [a for a in names if a not in aps]
            mismatches.append(
                '"%s" (%s) missing on %s' % (ssid, band, ", ".join(missing)))

    for band, ssids in sorted(ref["ssids"].items()):
        for ssid, spec in sorted(ssids.items()):
            for other in names[1:]:
                ospec = norms[other]["ssids"].get(band, {}).get(ssid)
                if not ospec:
                    continue
                for field, label in (("mode", "mode"), ("encryption", "encryption"),
                                     ("network", "network binding"), ("disabled", "enabled state")):
                    if spec[field] != ospec[field]:
                        mismatches.append('"%s" (%s) %s differs: %s=%r vs %s=%r' % (
                            ssid, band, label, names[0], spec[field], other, ospec[field]))
                if spec["key"] != ospec["key"]:
                    mismatches.append('"%s" (%s) key differs between %s and %s' % (
                        ssid, band, names[0], other))
    for band, rspec in sorted(ref["radios"].items()):
        for other in names[1:]:
            ospec = norms[other]["radios"].get(band)
            if not ospec:
                mismatches.append('%s radio missing on %s' % (band, other))
                continue
            if rspec["htmode"] != ospec["htmode"]:
                mismatches.append('%s channel width differs: %s=%s vs %s=%s' % (
                    band, names[0], rspec["htmode"], other, ospec["htmode"]))
            if rspec["disabled"] != ospec["disabled"]:
                mismatches.append('%s radio enabled state differs (%s vs %s)' % (
                    band, names[0], other))
    return {"match": not mismatches, "mismatches": mismatches, "compared": len(names)}


FLAP_DISCONNECTS = 6


def _flaps(log_by_ap):
    """Clients bouncing repeatedly, from the hostapd log window (~24h)."""
    out = []
    for ap, log in log_by_ap.items():
        counts = {}
        for line in (log or "").splitlines():
            m = LOG_LINE.match(line.strip())
            if not m:
                continue
            mac = m.group(4).upper()
            counts.setdefault(mac, {"connects": 0, "disconnects": 0})
            if m.group(3) == "AP-STA-DISCONNECTED":
                counts[mac]["disconnects"] += 1
            else:
                counts[mac]["connects"] += 1
        for mac, c in sorted(counts.items()):
            if c["disconnects"] >= FLAP_DISCONNECTS:
                out.append({"mac": mac, "ap": ap,
                            "connects": c["connects"], "disconnects": c["disconnects"]})
    out.sort(key=lambda f: -f["disconnects"])
    return out


DROP_WINDOW_S = 30 * 60
DROP_MIN = 3


def _recent_drops(log_by_ap, now_by_ap, window=DROP_WINDOW_S):
    """MAC -> disconnects in the last `window` seconds, across all APs.

    Log lines carry the AP's local time without a zone, so they are
    compared with the AP's own clock (`date` in the collect script), never
    with ours."""
    out = {}
    for ap, log in log_by_ap.items():
        try:
            ap_now = time.mktime(time.strptime(now_by_ap.get(ap) or "", "%Y-%m-%d %H:%M:%S"))
        except (ValueError, OverflowError):
            continue
        for line in (log or "").splitlines():
            m = LOG_LINE.match(line.strip())
            if not m or m.group(3) != "AP-STA-DISCONNECTED":
                continue
            try:
                ts = time.mktime(time.strptime(m.group(1), "%a %b %d %H:%M:%S %Y"))
            except (ValueError, OverflowError):
                continue
            if 0 <= ap_now - ts <= window:
                mac = m.group(4).upper()
                out[mac] = out.get(mac, 0) + 1
    return out


def _unstable(flaps, drops):
    """MAC -> short reason, for clients flapping (FLAP_DISCONNECTS in the
    log window) or dropped DROP_MIN+ times in the last DROP_WINDOW_S."""
    out = {}
    for f in flaps or []:
        out.setdefault(f["mac"], "flapping: %d disconnects" % f["disconnects"])
    for mac, n in (drops or {}).items():
        if n >= DROP_MIN and mac not in out:
            out[mac] = "dropped %d× in %d min" % (n, DROP_WINDOW_S // 60)
    return out


# ── Client name enrichment ──────────────────────────────────────────────────
#
# Hostnames come from three sources, best-first:
#   1. Kea DHCP leases (authoritative, covers every DHCP client) — requires a
#      one-time root-side mirror of the lease file, see README.
#   2. mDNS announcements via avahi-browse (works unprivileged; covers IoT:
#      Shelly, ESPHome, HomeKit, printers…). Cached ~60s to keep refreshes fast.
#   3. Reverse DNS via unbound (usually empty on stock setups).

# the plugin's own home on TuxWall 3.5.3+ (no file another plugin could plant), else /tmp as before
MDNS_CACHE = (os.path.join(os.environ["HOME"], "mdns-cache.json")
              if (os.environ.get("HOME") or "").startswith("/var/lib/tuxwall/plugin-home/")
              else "/tmp/tuxwall-openwrt-mdns.json")
MDNS_TTL = 60
KEA_LEASE_PATHS = ("/var/lib/tuxwall/kea-leases.csv", "/var/lib/kea/kea-leases4.csv")


KEA_CTRL_SOCKET = "/run/kea/kea4-ctrl-socket"


def _kea_names_socket():
    """MAC -> {ip, hostname} straight from Kea's control socket.

    The live lease store - every lease the daemon holds, including ones
    whose rows have not yet been (re)written to the CSV. Preferred over
    the CSV: Kea's LFC pass can leave the on-disk file nearly empty for
    hours (observed in the field - a 65-lease store behind an 11-row
    CSV) while the socket always tells the truth."""
    import socket as _socket
    try:
        s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(KEA_CTRL_SOCKET)
        s.sendall(json.dumps({"command": "lease4-get-all"}).encode())
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
        s.close()
        resp = json.loads(data.decode())
        if isinstance(resp, list):
            resp = resp[0] if resp else {}
        leases = ((resp.get("arguments") or {}).get("leases")) or []
        out = {}
        for l in leases:
            mac = (l.get("hw-address") or "").strip().upper()
            hostname = (l.get("hostname") or "").strip()
            if mac and hostname:
                out[mac] = {"ip": l.get("ip-address") or "",
                            "hostname": hostname}
        return out if out else None
    except Exception:
        return None


def _kea_names():
    """MAC -> {ip, hostname} from Kea, best source first:
    1. names handed over by the tuxwall parent (works in the demoted
       worker where the Kea socket is unreachable),
    2. the Kea control socket directly (root/dev context),
    3. the lease CSV files (fallback; the on-disk file can lag Kea's
       in-memory store for hours after an LFC pass)."""
    if _PASSED_LEASES:
        return _PASSED_LEASES
    socket_names = _kea_names_socket()
    if socket_names is not None:
        return socket_names
    for path in KEA_LEASE_PATHS:
        try:
            with open(path) as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        out = {}
        for line in lines:
            parts = line.split(",")
            # Kea lease CSV: address,hwaddr,client_id,valid_lifetime,expire,
            # subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
            # hostname is column 8 — parts[7] is the fqdn_rev 0/1 flag, which
            # is how every client ended up with hostname "0".
            if len(parts) < 9 or parts[0] == "address":
                continue
            ip, mac, hostname = parts[0].strip(), parts[1].strip().upper(), parts[8].strip()
            if mac and hostname:
                out[mac] = {"ip": ip, "hostname": hostname}
        if out:
            return out
    return {}


def _unescape_avahi(text):
    return (text.replace("\\032", " ").replace("\\064", "@")
                .replace("\\058", ":").replace("\\043", "#")
                .replace("\\.", "."))


ESP_MDNS_SERVICES = ("_esphomelib._tcp", "_shelly._tcp")
_MDNS_ESP_IPS = set()


def _mdns_names():
    """IP -> hostname from local mDNS announcements, with a small cache.
    Also remembers which IPs announce ESPHome / Shelly (_MDNS_ESP_IPS)."""
    try:
        with open(MDNS_CACHE) as f:
            cached = json.load(f)
        if time.time() - cached.get("ts", 0) < MDNS_TTL:
            _MDNS_ESP_IPS.update(str(x) for x in cached.get("esp") or [])
            return cached.get("names") or {}
    except Exception:
        pass
    try:
        proc = subprocess.run(
            ["/usr/bin/avahi-browse", "-artp"],
            capture_output=True, text=True, timeout=8,
        )
    except Exception:
        return {}
    names = {}
    for line in (proc.stdout or "").splitlines():
        if not line.startswith("="):
            continue
        parts = line.split(";")
        if len(parts) < 8 or parts[2] != "IPv4":
            continue
        name = _unescape_avahi(parts[3]) or _unescape_avahi(parts[6]).rstrip(".local")
        addr = parts[7]
        if name and addr and "." in addr:
            names.setdefault(addr, name)
            if parts[4] in ESP_MDNS_SERVICES:
                _MDNS_ESP_IPS.add(addr)
    try:
        with open(MDNS_CACHE + ".tmp", "w") as f:
            json.dump({"ts": time.time(), "names": names, "esp": sorted(_MDNS_ESP_IPS)}, f)
        os.replace(MDNS_CACHE + ".tmp", MDNS_CACHE)
    except OSError:
        pass
    return names


OUI_CSV = "/usr/share/ieee-data/oui.csv"
_ESPRESSIF_OUIS = None


def _espressif_ouis():
    """MAC prefixes (AABBCC) registered to Espressif, from the IEEE list
    when installed (ieee-data); empty otherwise."""
    global _ESPRESSIF_OUIS
    if _ESPRESSIF_OUIS is None:
        out = set()
        try:
            with open(OUI_CSV, errors="replace") as f:
                for line in f:
                    if "espressif" in line.lower():
                        parts = line.split(",", 2)
                        if len(parts) > 1 and re.match(r"^[0-9A-Fa-f]{6}$", parts[1].strip()):
                            out.add(parts[1].strip().upper())
        except OSError:
            pass
        _ESPRESSIF_OUIS = out
    return _ESPRESSIF_OUIS


def _esp_clients(rows):
    """MACs of clients that look like ESP32/ESP8266 devices."""
    ouis = _espressif_ouis()
    return {c["mac"] for c in rows
            if st.looks_esp(c.get("name") if c.get("name") != c["mac"] else "",
                            c["mac"].replace(":", "")[:6].upper() in ouis,
                            bool(c.get("ip")) and c["ip"] in _MDNS_ESP_IPS)}


def _enriched_names(clients):
    """Hostname per MAC, merging Kea > mDNS > reverse DNS. Also fills IPs."""
    kea = _kea_names()
    ips = {c.get("ip") for c in clients if c.get("ip")}
    for c in clients:
        k = kea.get(c.get("mac")) or {}
        if not c.get("ip") and k.get("ip"):
            c["ip"] = k["ip"]
            ips.add(k["ip"])
    mdns = _mdns_names() if ips else {}
    ptr = _reverse_names(sorted(ips)) if ips else {}
    out = {}
    for c in clients:
        mac, ip = c.get("mac"), c.get("ip")
        k = kea.get(mac) or {}
        name = k.get("hostname") or (mdns.get(ip) if ip else None) \
            or (ptr.get(ip) if ip else None)
        if name:
            out[mac] = name
    return out


# ── Wireless management (opt-in writes) ─────────────────────────────────────
#
# SSIDs are addressed by (band, ssid) — never by uci section names, which
# differ per AP. Every change is applied to ALL configured APs in one pass
# (per-AP results reported), using `uci commit wireless` + `wifi reload`.
# `wifi reload` only restarts hostapd — it never touches bridges or the
# management interface, unlike a full network restart.

ENCRYPTIONS = {"psk2": "psk2", "sae": "sae", "sae-mixed": "sae-mixed",
               "psk-mixed": "sae-mixed", "wpa2": "psk2", "wpa3": "sae",
               "wpa2-mixed": "sae-mixed", "none": "none"}
NETWORK_RE = re.compile(r"^[a-z0-9_]{1,15}$")


def _writable(cfg):
    if not cfg.get("manage_enabled"):
        raise RuntimeError("AP management is disabled — enable it in the plugin settings "
                           "(write access to your access points).")


def _validate_wlan(ssid, encryption, key, network):
    ssid = str(ssid or "").strip()
    if not (1 <= len(ssid) <= 32) or not all(32 <= ord(c) < 127 for c in ssid) \
            or any(q in ssid for q in ("'", '"', "\\")):
        raise RuntimeError("SSID must be 1-32 printable characters without quotes")
    enc = ENCRYPTIONS.get(str(encryption or "").strip().lower())
    if not enc:
        raise RuntimeError("Encryption must be one of: psk2, sae-mixed, sae, none")
    if not NETWORK_RE.match(str(network or "")):
        raise RuntimeError("Network must be a valid interface name (e.g. lan, iot)")
    if enc == "none":
        return ssid, enc, None, network
    key = str(key or "")
    if not (8 <= len(key) <= 63) or "'" in key or '"' in key or "\\" in key:
        raise RuntimeError("Password must be 8-63 characters without quotes "
                           "(required for %s)" % enc)
    return ssid, enc, key, network


def _wireless_map(text):
    """uci show wireless -> {radios: {band: section}, ifaces: {(band, ssid): [sections]}}."""
    sections = {}
    for line in (text or "").splitlines():
        m = UCI_LINE.match(line.strip())
        if not m:
            continue
        sections.setdefault(m.group(1), {})[m.group(2)] = m.group(3)
    radios, band_of_radio = {}, {}
    for name, opts in sections.items():
        if name.startswith("radio") or name.startswith("@wifi-device"):
            band = opts.get("band") or ("5g" if "VHT" in opts.get("htmode", "") else "2g")
            radios.setdefault(band, name)
            band_of_radio[name] = band
    ifaces = {}
    for name, opts in sections.items():
        if name.startswith("radio") or name.startswith("@wifi-device") or name == "globals":
            continue
        ssid = opts.get("ssid")
        if not ssid:
            continue
        band = band_of_radio.get(opts.get("device", ""), "2g")
        ifaces.setdefault((band, ssid), []).append(name)
    return {"radios": radios, "ifaces": ifaces, "sections": sections}


def _shell_quote(value):
    return "'" + str(value).replace("'", "'\\''") + "'"


def _apply_wireless(cfg, commands_by_host):
    """Run uci commands + commit + wifi reload on each AP. Returns per-host result."""
    tail = "\nuci commit wireless\nwifi reload\necho @@APPLIED\n"
    return _apply_script(cfg, {h: "\n".join(c) + tail for h, c in commands_by_host.items()},
                         extra_timeout=15)


def _wlan_list(cfg):
    contexts = _mgmt_context(cfg)
    networks = {}
    ap_names = []
    for ctx in contexts:
        if ctx.get("error"):
            continue
        ap_names.append(ctx["name"])
        for (band, ssid), secs in ctx["wmap"]["ifaces"].items():
            sec = ctx["wmap"]["sections"][secs[0]]
            net = {"band": band, "ssid": ssid,
                   "encryption": sec.get("encryption") or "",
                   "network": (sec.get("network") or "").split(" ")[0],
                   "disabled": sec.get("disabled") == "1",
                   "keys": []}
            key = networks.setdefault((band, ssid), net)
            key.setdefault("aps", []).append(ctx["name"])
            key["keys"].append(sec.get("key") or "")
    out = []
    for (band, ssid), net in sorted(networks.items()):
        out.append({
            "band": band, "ssid": ssid,
            "encryption": net["encryption"], "network": net["network"],
            "disabled": net["disabled"],
            "aps": net.get("aps", []),
            "keys_match": len(set(net["keys"])) <= 1,
            "key_set": any(net["keys"]),
        })
    return {"ok": True, "networks": out, "aps": sorted(set(ap_names)),
            "manage_enabled": bool(cfg.get("manage_enabled"))}


def _wlan_save(cfg, payload):
    _writable(cfg)
    confirm = bool(payload.get("confirm"))
    new_ssid = str(payload.get("new_ssid") or "").strip()
    old_ssid = str(payload.get("ssid") or "").strip()
    if not old_ssid:
        raise RuntimeError("Current SSID is required")
    band = payload.get("band")
    if band not in ("2g", "5g"):
        raise RuntimeError("Band must be 2g or 5g")
    ssid, enc, _, network = _validate_wlan(
        new_ssid or old_ssid, payload.get("encryption"), "placeholder-key",
        payload.get("network"))
    key = str(payload.get("key") or "")
    if key:
        if not (8 <= len(key) <= 63) or any(q in key for q in ("'", '"', "\\")):
            raise RuntimeError("Password must be 8-63 characters without quotes")
    if not confirm:
        impact = []
        if new_ssid and new_ssid != old_ssid:
            impact.append("renaming disconnects every client on it")
        if key:
            impact.append("all clients must re-enter the new password")
        if payload.get("disabled"):
            impact.append("the network will stop broadcasting")
        return {"ok": False, "needs_confirm": True,
                "error": "This change applies to every AP%s — confirm to apply."
                % (" and " + " / ".join(impact) if impact else "")}
    contexts = _mgmt_context(cfg)
    commands_by_host, notes = {}, []
    for ctx in contexts:
        if ctx.get("error"):
            commands_by_host[ctx["host"]] = ["echo 'AP unreachable — NOT applied'"]
            notes.append("%s unreachable" % ctx["host"])
            continue
        wmap = ctx["wmap"]
        secs = wmap["ifaces"].get((band, old_ssid), [])
        if not secs:
            commands_by_host[ctx["host"]] = ["echo 'SSID not found on this AP — NOT applied'"]
            notes.append("%s: %s/%s missing" % (ctx["name"], band, old_ssid))
            continue
        cmds = []
        for sec in secs:
            cmds.append("uci set wireless.%s.ssid=%s" % (sec, _shell_quote(ssid)))
            cmds.append("uci set wireless.%s.encryption=%s" % (sec, _shell_quote(enc)))
            if key:
                cmds.append("uci set wireless.%s.key=%s" % (sec, _shell_quote(key)))
            cmds.append("uci set wireless.%s.network=%s" % (sec, _shell_quote(network)))
            cmds.append("uci set wireless.%s.disabled=%s"
                        % (sec, "1" if payload.get("disabled") else "0"))
        commands_by_host[ctx["host"]] = cmds
    applied = _apply_wireless(cfg, commands_by_host)
    return {"ok": all(r.get("ok") for r in applied.values()) and applied,
            "results": applied, "notes": notes}


def _wlan_add(cfg, payload):
    _writable(cfg)
    ssid, enc, key, network = _validate_wlan(
        payload.get("ssid"), payload.get("encryption"), payload.get("key"), payload.get("network"))
    band = payload.get("band")
    if band not in ("2g", "5g"):
        raise RuntimeError("Band must be 2g or 5g")
    if not payload.get("confirm"):
        return {"ok": False, "needs_confirm": True,
                "error": "This creates the SSID on every AP — send confirm:true to apply."}
    contexts = _mgmt_context(cfg)
    commands_by_host = {}
    for ctx in contexts:
        if ctx.get("error"):
            commands_by_host[ctx["host"]] = ["echo 'AP unreachable — NOT applied'"]
            continue
        wmap = ctx["wmap"]
        radio = wmap["radios"].get(band)
        if not radio:
            commands_by_host[ctx["host"]] = ["echo 'No %s radio on this AP — NOT applied'" % band]
            continue
        if (band, ssid) in wmap["ifaces"]:
            commands_by_host[ctx["host"]] = ["echo 'SSID already exists on this AP — NOT applied'"]
            continue
        cmds = ["uci add wireless wifi-iface",
                "uci set wireless.@wifi-iface[-1].device=%s" % _shell_quote(radio),
                "uci set wireless.@wifi-iface[-1].mode='ap'",
                "uci set wireless.@wifi-iface[-1].ssid=%s" % _shell_quote(ssid),
                "uci set wireless.@wifi-iface[-1].encryption=%s" % _shell_quote(enc)]
        if key is not None:
            cmds.append("uci set wireless.@wifi-iface[-1].key=%s" % _shell_quote(key))
        cmds.append("uci set wireless.@wifi-iface[-1].network=%s" % _shell_quote(network))
        commands_by_host[ctx["host"]] = cmds
    applied = _apply_wireless(cfg, commands_by_host)
    return {"ok": all(r.get("ok") for r in applied.values()) and applied,
            "results": applied}


def _wlan_delete(cfg, payload):
    _writable(cfg)
    band, ssid = payload.get("band"), str(payload.get("ssid") or "").strip()
    if not ssid:
        raise RuntimeError("SSID is required")
    if not payload.get("confirm"):
        return {"ok": False, "needs_confirm": True,
                "error": "Deleting an SSID disconnects every client on it — "
                         "send confirm:true to apply."}
    contexts = _mgmt_context(cfg)
    commands_by_host = {}
    for ctx in contexts:
        if ctx.get("error"):
            commands_by_host[ctx["host"]] = ["echo 'AP unreachable — NOT applied'"]
            continue
        secs = ctx["wmap"]["ifaces"].get((band, ssid), [])
        if not secs:
            commands_by_host[ctx["host"]] = ["echo 'SSID not found on this AP — nothing to do'"]
            continue
        commands_by_host[ctx["host"]] = ["uci delete wireless.%s" % s for s in secs]
    applied = _apply_wireless(cfg, commands_by_host)
    return {"ok": all(r.get("ok") for r in applied.values()) and applied,
            "results": applied}


def _radio_channel(cfg, payload):
    _writable(cfg)
    band = payload.get("band")
    channel = str(payload.get("channel") or "").strip()
    target = str(payload.get("ap") or "").strip()
    if band not in ("2g", "5g") or not channel.isdigit():
        raise RuntimeError("band (2g/5g) and numeric channel are required")
    if not payload.get("confirm"):
        return {"ok": False, "needs_confirm": True,
                "error": "Changing the channel briefly blips clients on that radio — "
                         "send confirm:true to apply."}
    contexts = _mgmt_context(cfg)
    commands_by_host = {}
    for ctx in contexts:
        if ctx.get("error"):
            continue
        if target and ctx["name"] != target and ctx["host"] != target:
            continue
        radio = ctx["wmap"]["radios"].get(band)
        if not radio:
            continue
        commands_by_host[ctx["host"]] = ["uci set wireless.%s.channel=%s"
                                         % (radio, _shell_quote(channel))]
    if not commands_by_host:
        raise RuntimeError("No matching access point for channel change")
    applied = _apply_wireless(cfg, commands_by_host)
    return {"ok": all(r.get("ok") for r in applied.values()) and applied,
            "results": applied}


def _vlan_view(ctx):
    """One AP's network map -> normalized VLAN rows."""
    nmap = ctx["nmap"]
    dmap = ctx["dmap"]
    rows = []
    for v in nmap["vlans"]:
        vid = v["vlan"]
        base = _base_eth(nmap)
        tag_if = "%s.%s" % (base, vid) if base else ""
        bridge = ""
        for bname, b in nmap["bridges"].items():
            if tag_if and tag_if in b["ports"]:
                bridge = bname
                break
        interface, proto, dhcp_ignore = "", "", False
        for iname, i in nmap["interfaces"].items():
            if (bridge and i["device"] == bridge) or (tag_if and i["device"] == tag_if):
                interface, proto = iname, i["proto"]
                dhcp_ignore = (dmap.get(iname) or {}).get("ignore", False)
                break
        rows.append({"vlan": vid, "ports": v["ports"],
                     "description": v["description"], "bridge": bridge,
                     "interface": interface, "proto": proto,
                     "dhcp_ignore": dhcp_ignore, "section": v["section"]})
    return rows


def _base_eth(nmap):
    """Base ethernet name (e.g. eth0) from the management bridge's port."""
    for bname, b in nmap["bridges"].items():
        for p in b["ports"]:
            m = re.match(r"^(eth\d+)\.1$", p)
            if m:
                return m.group(1)
    return ""


def _validate_vlan_ports(tokens, nmap):
    cpu = nmap["cpu_port"]
    if not cpu:
        raise RuntimeError("Could not identify the CPU port from the switch config")
    seen = set()
    for t in tokens:
        if not re.match(r"^\d{1,2}t?$", t) or t in seen:
            raise RuntimeError("Invalid or duplicate port token: %r" % t)
        seen.add(t)
    if cpu not in tokens:
        raise RuntimeError("The CPU port (%s) must be included, tagged" % cpu)
    if not any(not t.endswith("t") for t in tokens) and not any(
            t.endswith("t") and t != cpu for t in tokens):
        raise RuntimeError("At least one physical port must carry the VLAN")
    return tokens


def _vlan_list(cfg):
    contexts = _mgmt_context(cfg)
    merged, ap_names = {}, []
    for ctx in contexts:
        if ctx.get("error"):
            continue
        ap_names.append(ctx["name"])
        for row in _vlan_view(ctx):
            key = str(row["vlan"])
            m = merged.setdefault(key, {"vlan": key, "aps": [], "variants": []})
            m["aps"].append(ctx["name"])
            m["variants"].append(row)
    vlans = []
    for key, m in sorted(merged.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0):
        ref = m["variants"][0]
        consistent = all(_same_vlan(v, ref) for v in m["variants"])
        vlans.append({
            "vlan": key, "description": ref["description"], "ports": ref["ports"],
            "bridge": ref["bridge"], "interface": ref["interface"], "proto": ref["proto"],
            "dhcp_guard": ref["dhcp_ignore"], "aps": sorted(set(m["aps"])),
            "consistent": consistent, "protected": key == "1",
        })
    nmap0 = next((c["nmap"] for c in contexts if not c.get("error")), {})
    return {"ok": True, "vlans": vlans, "aps": sorted(set(ap_names)),
            "physical_ports": nmap0.get("physical_ports") or [],
            "cpu_port": nmap0.get("cpu_port") or "",
            "manage_enabled": bool(cfg.get("manage_enabled"))}


def _same_vlan(a, b):
    if sorted(a.get("ports") or []) != sorted(b.get("ports") or []):
        return False
    return all(a.get(f) == b.get(f) for f in ("description", "bridge", "interface", "proto", "dhcp_ignore"))


def _vlan_add(cfg, payload):
    _writable(cfg)
    try:
        vid = int(str(payload.get("vlan") or "").strip())
    except ValueError:
        raise RuntimeError("VLAN ID must be a number")
    if not (2 <= vid <= 4094):
        raise RuntimeError("VLAN ID must be 2-4094 (1 is the management VLAN)")
    name = str(payload.get("name") or "").strip().lower()
    if not NETWORK_RE.match(name) or name in ("lan", "loopback", "wan"):
        raise RuntimeError("Name must be a unique interface name (not lan/wan)")
    desc = str(payload.get("description") or "").strip()
    ports = str(payload.get("ports") or "").strip().split()
    if not payload.get("confirm"):
        return {"ok": False, "needs_confirm": True,
                "error": "This creates the VLAN, bridge, interface and DHCP guards on "
                         "every AP, then restarts their network stack (~15s). Send confirm:true."}
    contexts = _mgmt_context(cfg)
    commands_by_host, notes = {}, []
    for ctx in contexts:
        if ctx.get("error"):
            commands_by_host[ctx["host"]] = ["echo 'AP unreachable — NOT applied'"]
            continue
        nmap = ctx["nmap"]
        base = _base_eth(nmap)
        if not base or not nmap["switch"]:
            commands_by_host[ctx["host"]] = ["echo 'Switch/base interface not detected — NOT applied'"]
            notes.append("%s: no switch config detected" % ctx["name"])
            continue
        if any(v["vlan"] == str(vid) for v in nmap["vlans"]):
            commands_by_host[ctx["host"]] = ["echo 'VLAN %d already exists — NOT applied'" % vid]
            continue
        if name in nmap["interfaces"]:
            commands_by_host[ctx["host"]] = ["echo 'Interface %s already exists — NOT applied'" % name]
            continue
        try:
            _validate_vlan_ports(ports, nmap)
        except RuntimeError as exc:
            commands_by_host[ctx["host"]] = ["echo %s" % _shell_quote("Error: %s — NOT applied" % exc)]
            continue
        switch = nmap["switch"]
        cmds = [
            "uci add network switch_vlan",
            "uci set network.@switch_vlan[-1].device=%s" % _shell_quote(switch),
            "uci set network.@switch_vlan[-1].vlan=%s" % _shell_quote(str(vid)),
            "uci set network.@switch_vlan[-1].ports=%s" % _shell_quote(" ".join(ports)),
            "uci add network device",
            "uci set network.@device[-1].name=%s" % _shell_quote("br-" + name),
            "uci set network.@device[-1].type='bridge'",
            "uci set network.@device[-1].ports=%s" % _shell_quote("%s.%d" % (base, vid)),
            "uci set network.%s=interface" % name,
            "uci set network.%s.device=%s" % (name, _shell_quote("br-" + name)),
            "uci set network.%s.proto='dhcp'" % name,
            "uci set dhcp.%s=dhcp" % name,
            "uci set dhcp.%s.interface=%s" % (name, _shell_quote(name)),
            "uci set dhcp.%s.ignore='1'" % name,
            "uci set dhcp.%s.ra='disabled'" % name,
            "uci set dhcp.%s.dhcpv6='disabled'" % name,
        ]
        if desc:
            cmds.append("uci set network.@switch_vlan[-1].description=%s" % _shell_quote(desc))
        commands_by_host[ctx["host"]] = cmds
    applied = _apply_network(cfg, commands_by_host)
    return {"ok": all(r.get("ok") for r in applied.values()) and applied,
            "results": applied, "notes": notes,
            "message": "VLANs created; APs restart their network stack (~15s)."}


def _vlan_save(cfg, payload):
    _writable(cfg)
    try:
        vid = int(str(payload.get("vlan") or "").strip())
    except ValueError:
        raise RuntimeError("VLAN ID must be a number")
    if vid == 1:
        raise RuntimeError("VLAN 1 is the management VLAN — edit it over SSH instead")
    desc = str(payload.get("description") or "").strip()
    ports = str(payload.get("ports") or "").strip().split()
    if not payload.get("confirm"):
        return {"ok": False, "needs_confirm": True,
                "error": "Port/description changes restart the APs' network stack "
                         "(~15s). Send confirm:true."}
    contexts = _mgmt_context(cfg)
    commands_by_host, notes = {}, []
    for ctx in contexts:
        if ctx.get("error"):
            commands_by_host[ctx["host"]] = ["echo 'AP unreachable — NOT applied'"]
            continue
        nmap = ctx["nmap"]
        target = next((v for v in nmap["vlans"] if v["vlan"] == str(vid)), None)
        if not target:
            commands_by_host[ctx["host"]] = ["echo 'VLAN %d not found — NOT applied'" % vid]
            continue
        try:
            _validate_vlan_ports(ports, nmap)
        except RuntimeError as exc:
            commands_by_host[ctx["host"]] = ["echo %s" % _shell_quote("Error: %s — NOT applied" % exc)]
            continue
        cmds = ["uci set network.%s.ports=%s" % (target["section"], _shell_quote(" ".join(ports)))]
        if desc:
            cmds.append("uci set network.%s.description=%s" % (target["section"], _shell_quote(desc)))
        commands_by_host[ctx["host"]] = cmds
    applied = _apply_network(cfg, commands_by_host)
    return {"ok": all(r.get("ok") for r in applied.values()) and applied,
            "results": applied, "notes": notes}


def _vlan_delete(cfg, payload):
    _writable(cfg)
    try:
        vid = int(str(payload.get("vlan") or "").strip())
    except ValueError:
        raise RuntimeError("VLAN ID must be a number")
    if vid == 1:
        raise RuntimeError("VLAN 1 is the management VLAN — it cannot be deleted")
    if not payload.get("confirm"):
        return {"ok": False, "needs_confirm": True,
                "error": "This removes the VLAN, bridge and interface from every AP. "
                         "Send confirm:true."}
    contexts = _mgmt_context(cfg)
    commands_by_host, notes = {}, []
    for ctx in contexts:
        if ctx.get("error"):
            commands_by_host[ctx["host"]] = ["echo 'AP unreachable — NOT applied'"]
            continue
        nmap, wmap = ctx["nmap"], ctx["wmap"]
        target = next((v for v in nmap["vlans"] if v["vlan"] == str(vid)), None)
        if not target:
            commands_by_host[ctx["host"]] = ["echo 'VLAN %d not found — nothing to do'" % vid]
            continue
        # refuse if any SSID is bound to this VLAN's interface
        view = {r["vlan"]: r for r in _vlan_view(ctx)}
        iface = view.get(str(vid), {}).get("interface")
        if iface:
            bound = [ssid for (band, ssid), _ in wmap["ifaces"].items()
                     if any(wmap["sections"][s].get("network", "") == iface
                            for s in wmap["ifaces"][(band, ssid)])]
            if bound:
                commands_by_host[ctx["host"]] = [
                    "echo %s" % _shell_quote("Error: SSIDs bound to interface '%s' (%s) — "
                                             "move or delete them first" % (iface, ", ".join(bound)))]
                notes.append("%s: SSIDs depend on this VLAN" % ctx["name"])
                continue
        cmds = ["uci delete network.%s" % target["section"]]
        if iface:
            cmds.append("uci delete network.%s" % iface)
            cmds.append("uci -q delete dhcp.%s >/dev/null 2>&1 || true" % iface)
        base = _base_eth(nmap)
        bridge = view.get(str(vid), {}).get("bridge")
        if bridge and bridge in nmap["bridges"]:
            cmds.append("uci delete network.%s" % nmap["bridges"][bridge]["section"])
        commands_by_host[ctx["host"]] = cmds
    applied = _apply_network(cfg, commands_by_host)
    return {"ok": all(r.get("ok") for r in applied.values()) and applied,
            "results": applied, "notes": notes}


# ── Actions ─────────────────────────────────────────────────────────────────

def _hostkey_status(cfg, results):
    """Per-host pin state for the UI + the config value to persist (pins
    learned by this plugin that the root-owned config does not hold yet)."""
    pins = ost.effective_pins(cfg.get("host_keys"))
    out = {}
    for host in cfg["hosts"]:
        p = pins.get(host)
        res = results.get(host)
        entry = {"pinned": bool(p), "source": (p or {}).get("source") or "",
                 "fingerprints": [{"type": t, "fp": ost.fingerprint(b)} for t, b in (p or {}).get("keys") or []],
                 "changed": isinstance(res, HostKeyChanged)}
        out[host] = entry
    return {"hosts": out, "save_config": ost.merged_config_pins(cfg.get("host_keys"), cfg["hosts"])}


def _test(cfg):
    results = _gather(cfg)
    out = []
    for host in cfg["hosts"]:
        res = results.get(host)
        if isinstance(res, Exception) or res is None:
            out.append({"host": host, "ok": False, "error": str(res) if res else "no response",
                        "hostkey_changed": isinstance(res, HostKeyChanged)})
            continue
        board = _json(_sections(res).get("@@BOARD", "{}"))
        wireless = _json(_sections(res).get("@@WIRELESS", "{}"))
        radios = [k for k, v in wireless.items() if v.get("up")]
        out.append({
            "host": host, "ok": True,
            "hostname": board.get("hostname") or host,
            "model": board.get("model") or "",
            "version": (board.get("release") or {}).get("version") or "",
            "radios_up": len(radios),
        })
    ok = all(r.get("ok") for r in out) and out
    return {"ok": bool(ok), "results": out, "hostkeys": _hostkey_status(cfg, results),
            "message": ("Connected to all %d access points." % len(out)) if ok
            else "One or more access points failed — see results."}


def _process_stats(aps, clients, now, alerts=None):
    """Deltas against the previous poll (CPU, throughput, channel busy %,
    tx failures), the 24 h history sample, sticky-client sightings,
    failed-transmission streaks and the problem list. Runs under the state
    lock; works without state too. alerts: {settings, unstable, esp}."""
    alerts = alerts or {}
    aset = alerts.get("settings") or st.alert_settings({})
    with ost.Locked():
        s = ost.load_state()
        poll = s.get("poll") if isinstance(s.get("poll"), dict) else {}
        dt = now - (poll.get("t") or 0)
        prev = poll if 0 < dt <= 3600 else {}
        cur = {"t": now, "cpu": {}, "ap": {}, "radio": {}, "sta": {}}

        for ap in aps:
            hk = ap["ip"]
            cpu = ap.pop("_cpustat", None)
            cur["cpu"][hk] = list(cpu) if cpu else None
            pc = (prev.get("cpu") or {}).get(hk)
            ap["health"]["cpu_pct"] = st.cpu_percent(tuple(pc) if pc else None, cpu)
            cur["ap"][hk] = [ap.get("rx_bytes"), ap.get("tx_bytes")]
            pa = (prev.get("ap") or {}).get(hk) or [None, None]
            ap["throughput"] = {"rx_bps": st.rate(pa[0], ap.get("rx_bytes"), dt) if prev else None,
                                "tx_bps": st.rate(pa[1], ap.get("tx_bytes"), dt) if prev else None,
                                "window_s": int(dt) if prev else None}
            for r in ap["radios"]:
                key = "%s|%s" % (hk, r["name"])
                sv = r.pop("_survey", None)
                r.pop("_bytes", None)
                cur["radio"][key] = sv
                air = st.airtime((prev.get("radio") or {}).get(key), sv)
                r["airtime"] = air
                r["busy"] = air["busy"] if air else None
                r["hint"] = st.interference_hint(air, r.get("noise"))

        for c in clients:
            key = "%s|%s" % (c.get("_hk"), c["mac"])
            sta = c.pop("_sta", None) or {}
            cur["sta"][key] = sta
            c["tx"] = st.tx_stats((prev.get("sta") or {}).get(key), sta)

        # history sample (~5 min): rates over the window since the last sample
        sample_prev = s.get("sample") if isinstance(s.get("sample"), dict) else {}
        sdt = now - (sample_prev.get("t") or 0)
        sp = sample_prev if 0 < sdt <= 1200 else {}
        sample = {"t": int(now), "aps": {}, "radios": {}}
        for ap in aps:
            hk = ap["ip"]
            bands = {}
            for c in clients:
                if c.get("_hk") == hk:
                    bands[c.get("band") or "?"] = bands.get(c.get("band") or "?", 0) + 1
            pa = (sp.get("ap") or {}).get(hk) or [None, None]
            sample["aps"][hk] = {"n": ap["name"], "c": ap["clients"], "b": bands,
                                 "rx": st.rate(pa[0], ap.get("rx_bytes"), sdt) if sp else None,
                                 "tx": st.rate(pa[1], ap.get("tx_bytes"), sdt) if sp else None}
            for r in ap["radios"]:
                key = "%s|%s" % (hk, r["name"])
                air = st.airtime((sp.get("radio") or {}).get(key), cur["radio"].get(key)) if sp else None
                if not air or air.get("basis") != "interval":
                    air = r["airtime"] if (r.get("airtime") or {}).get("basis") == "interval" else None
                sample["radios"][key] = {"ap": ap["name"], "r": r["name"], "band": r["radio"],
                                         "ch": r["channel"], "b": air["busy"] if air else None}
        history, appended = st.history_append(s.get("history"), sample, now)
        if appended:
            s["sample"] = {"t": now, "ap": cur["ap"], "radio": cur["radio"]}
        s["history"] = history
        if dt >= 5 or not prev:
            s["poll"] = cur
        s["sightings"] = st.update_sightings(s.get("sightings"), clients, now)
        sightings = s["sightings"]
        s["txstreak"] = st.update_streaks(s.get("txstreak"), clients, now,
                                          aset["limits"], aset["min_packets"])
        streaks = s["txstreak"]
        ost.save_state(s)

    for c in clients:
        e = streaks.get(c["mac"]) or {}
        c["tx_streak"] = e.get("n") or 0
        c["tx_sustained"] = st.sustained(streaks, c["mac"], now)
    busy_now = {"%s|%s" % (ap["ip"], r["name"]): r["busy"] for ap in aps for r in ap["radios"]
                if r.get("busy") is not None}
    tx = st.tx_alerts(clients, streaks, now, aset["limits"], aset["mute"],
                      alerts.get("unstable"), alerts.get("esp"))
    return _problems(aps, clients, history, busy_now, sightings, now, tx, aset["mute"])


def _problems(aps, clients, history, busy_now, sightings, now, tx_problems=None, mute=None):
    """Problem highlights. `incident: True` ones are raised as TuxWall
    incidents; the rest are dashboard hints only. Muted MACs ("Don't warn
    about these devices") are left out of the sticky-client list."""
    mute = mute or set()
    out = []
    radio_info = {"%s|%s" % (ap["ip"], r["name"]): (ap, r) for ap in aps for r in ap["radios"]}
    for item in st.congested_radios(history, busy_now):
        ap, r = radio_info.get(item["key"], ({"name": item["key"]}, {"name": "", "channel": ""}))
        out.append({"kind": "congested", "severity": "warning", "incident": True,
                    "key": "congested:%s:%s" % (ap.get("name"), r.get("name")),
                    "ap": ap.get("name"), "radio": r.get("name"),
                    "title": "Congested channel %s on %s" % (r.get("channel"), ap.get("name")),
                    "detail": "Channel busy %.0f%% on average over the last %d samples (now %.0f%%). "
                              "Consider another channel (RF tab) or a narrower width."
                              % (item["avg"], item["samples"], item["now"] or 0)})
    for key, busy in busy_now.items():
        ap, r = radio_info[key]
        air = r.get("airtime") or {}
        if busy >= 80 and air.get("basis") == "interval" and \
                not any(p["kind"] == "congested" and p["radio"] == r["name"] and p["ap"] == ap["name"] for p in out):
            out.append({"kind": "busy", "severity": "info", "incident": False,
                        "key": "busy:%s:%s" % (ap["name"], r["name"]), "ap": ap["name"], "radio": r["name"],
                        "title": "Channel %s on %s is busy right now (%.0f%%)" % (r["channel"], ap["name"], busy),
                        "detail": r.get("hint") or ""})

    radios = [{"ap": ap["name"], "radio": r["name"], "band": r["radio"], "channel": r["channel"],
               "freq": r.get("freq"), "center1": r.get("center1"), "width_mhz": r.get("width_mhz")}
              for ap in aps for r in ap["radios"] if r.get("up") is not False and r.get("freq")]
    per_band = {}
    for r in radios:
        per_band[r["band"]] = per_band.get(r["band"], 0) + 1
    for ov in st.overlaps(radios):
        crowded = ov["band"] == "2g" and per_band.get("2g", 0) > 3
        what = "the same channel" if ov["co_channel"] else "overlapping channels"
        out.append({"kind": "overlap", "severity": "info" if crowded else "warning", "incident": not crowded,
                    "key": ("overlap:%s:%s:%s" % (ov["band"], ov["a"], ov["b"]))[:80],
                    "ap": ov["a"], "radio": ov["a_radio"],
                    "title": "%s and %s use %s (%s)" % (ov["a"], ov["b"], what,
                                                        {"2g": "2.4 GHz", "5g": "5 GHz", "6g": "6 GHz"}.get(ov["band"], ov["band"])),
                    "detail": "%s ch %s overlaps %s ch %s — your own APs compete for airtime.%s"
                              % (ov["a"], ov["a_channel"], ov["b"], ov["b_channel"],
                                 " With more than three 2.4 GHz radios some overlap is unavoidable." if crowded
                                 else " Use non-overlapping channels (2.4 GHz: 1/6/11).")})

    # sustained failed transmissions: info alone, warning with dropped connections
    out.extend(tx_problems or [])
    sticky = [x for x in st.sticky_clients(clients, sightings, now) if x["mac"] not in mute]
    if sticky:
        out.append({"kind": "sticky", "severity": "info", "incident": True, "key": "sticky-clients",
                    "title": "%d possibly sticky client%s" % (len(sticky), "" if len(sticky) == 1 else "s"),
                    "detail": "; ".join("%s: %d dBm on %s, was %d dBm on %s %d min ago"
                                        % (x["name"], x["signal"], x["ap"], x["better_signal"], x["better_ap"],
                                           x["minutes_ago"]) for x in sticky[:6])
                              + ". Consider 802.11k/v/r or a minimum-signal kick (usteer).",
                    "macs": [x["mac"] for x in sticky]})
    return out


def _overview(cfg):
    results = _gather(cfg)
    aps, errors = [], []
    for host in cfg.get("bad_hosts") or []:
        errors.append({"host": host, "error": "invalid host name in settings — not contacted"})
    for host in cfg["hosts"]:
        res = results.get(host)
        if isinstance(res, Exception) or res is None:
            errors.append({"host": host, "error": str(res) if res else "no response",
                           "hostkey_changed": isinstance(res, HostKeyChanged)})
            continue
        try:
            aps.append(_build_ap(host, res))
        except Exception as exc:
            errors.append({"host": host, "error": "parse error: %s" % exc})

    all_clients = {}
    local_arp = _local_arp()
    uci_by_ap, log_by_ap, now_by_ap = {}, {}, {}
    for ap in aps:
        ap_neigh = ap.pop("_neigh") or {}
        uci_by_ap[ap["name"]] = ap.pop("_uci_wireless", "")
        log_by_ap[ap["name"]] = ap.pop("_log", "")
        now_by_ap[ap["name"]] = ap.pop("_now", "")
        for cmac, row in (ap.pop("_clients_raw") or {}).items():
            row["ip"] = local_arp.get(cmac) or row.get("ip") or ap_neigh.get(cmac, "")
            all_clients.setdefault(cmac, row)
    parity = _parity(uci_by_ap)
    flaps = _flaps(log_by_ap)
    rows = list(all_clients.values())
    hostnames = _enriched_names(rows)
    for c in rows:
        c["name"] = hostnames.get(c["mac"]) or c["mac"]
    now = time.time()
    aset = cfg.get("tx_alerts") or st.alert_settings({})
    esp = _esp_clients(rows)
    alerts = {"settings": aset, "esp": esp,
              "unstable": _unstable(flaps, _recent_drops(log_by_ap, now_by_ap))}
    try:
        problems = _process_stats(aps, rows, now, alerts)
    except Exception as exc:
        problems = []
        errors.append({"host": "", "error": "statistics: %s" % exc})
    if aset["warnings"]:
        problems.append({"kind": "settings", "severity": "info", "incident": False, "key": "settings",
                         "title": "Some plugin settings were ignored",
                         "detail": "; ".join(aset["warnings"])[:600]})
    noise_by_radio = {(ap["ip"], r["name"]): r.get("noise") for ap in aps for r in ap["radios"]}

    out_clients = []
    for c in rows:
        cmac = c["mac"]
        ip = c.get("ip") or ""
        hostname = hostnames.get(cmac, "")
        sig = c.get("signal_avg", c.get("signal"))
        noise = noise_by_radio.get((c.get("ap_ip"), c.get("_radio")))
        limit = st.band_limit(c.get("band"), aset["limits"])
        grade, reasons = st.grade_client(sig, noise, c.get("tx"), limit)
        txp = c.get("tx_phy") or {}
        tx = c.get("tx") or {}
        out_clients.append({
            "name": hostname or cmac,
            "hostname": hostname,
            "ip": ip,
            "mac": cmac,
            "ssid": c.get("ssid") or "",
            "ap": c.get("ap") or "",
            "ap_ip": c.get("ap_ip") or "",
            "ap_mac": c.get("ap_mac") or "",
            "band": c.get("band") or "",
            "ifname": c.get("ifname") or "",
            "signal": c.get("signal"),
            "signal_avg": c.get("signal_avg"),
            "noise": noise,
            "snr": (sig - noise) if isinstance(sig, int) and isinstance(noise, int) else None,
            "rx_rate": c.get("rx_rate"),
            "tx_rate": c.get("tx_rate"),
            "tx_phy": c.get("tx_phy"),
            "rx_phy": c.get("rx_phy"),
            "standard": c.get("standard"),
            "standard_label": st.STD_LABEL.get(c.get("standard") or "", ""),
            "mcs": txp.get("mcs"),
            "nss": txp.get("nss"),
            "inactive_ms": c.get("inactive_ms"),
            "tx_retries": tx.get("retry_pct"),
            "tx_failed_pct": tx.get("failed_pct"),
            "tx_packets": tx.get("packets"),
            "tx_basis": tx.get("basis"),
            "tx_limit": limit,
            "tx_streak": c.get("tx_streak") or 0,
            "tx_sustained": bool(c.get("tx_sustained")),
            "tx_muted": cmac in aset["mute"],
            "esp": cmac in esp,
            "grade": grade,
            "grade_reasons": reasons,
            "uptime": _uptime(c.get("connected_time")),
            "uptime_seconds": c.get("connected_time") or 0,
            "wired": False,
            "vlan": c.get("network") or "",
            "network": c.get("network") or "",
        })
    out_clients.sort(key=lambda x: (x["name"] or "").lower())
    for f in flaps:
        f["muted"] = f["mac"] in aset["mute"]
    return {"ok": not errors, "aps": aps, "clients": out_clients,
            "errors": errors, "parity": parity, "flaps": flaps,
            "problems": problems,
            "hostkeys": _hostkey_status(cfg, results),
            "manage_enabled": bool(cfg.get("manage_enabled")),
            "state_ok": bool(ost.state_dir()),
            "source": "openwrt-ssh"}


def _incidents(cfg):
    data = _overview(cfg)
    # "Don't warn about these devices": no flapping, weak-signal, sticky or
    # failed-transmission alerts for them (an open one resolves)
    mute = (cfg.get("tx_alerts") or st.alert_settings(cfg))["mute"]

    def muted(mac, flag=False):
        return bool(flag) or str(mac or "").upper() in mute
    incidents = []
    for err in data.get("errors") or []:
        if err.get("hostkey_changed"):
            incidents.append({
                "key": "ap-hostkey:" + err["host"],
                "severity": "critical",
                "title": "Access point SSH host key changed: %s" % err["host"],
                "detail": err["error"][:500],
            })
            continue
        incidents.append({
            "key": "ap-offline:" + (err["host"] or "stats"),
            "severity": "warning",
            "title": "Access point unreachable: %s" % err["host"] if err["host"] else "WiFi statistics failed",
            "detail": "SSH collection failed: %s" % err["error"][:200] if err["host"] else err["error"][:200],
        })
    for ap in data.get("aps") or []:
        for radio in ap.get("radios") or []:
            if radio.get("up") is False and not radio.get("disabled"):
                incidents.append({
                    "key": "ap-radio:%s:%s" % (ap.get("mac") or ap["name"], radio["name"]),
                    "severity": "warning",
                    "title": "Radio down on %s" % ap["name"],
                    "detail": "%s (%s) is not up." % (radio["name"], radio.get("radio") or "radio"),
                })
    weak = [c["name"] for c in data.get("clients") or []
            if isinstance(c.get("signal"), int) and c["signal"] <= WEAK_SIGNAL_DBM
            and not muted(c.get("mac"), c.get("tx_muted"))]
    if weak:
        incidents.append({
            "key": "weak-wifi-clients",
            "severity": "warning",
            "title": "%d WiFi client%s with weak signal" % (len(weak), "" if len(weak) == 1 else "s"),
            "detail": "Signal ≤ %d dBm: %s%s" % (WEAK_SIGNAL_DBM, ", ".join(weak[:8]),
                                                  "…" if len(weak) > 8 else ""),
        })
    parity = data.get("parity") or {}
    if parity and not parity.get("match", True):
        mism = parity.get("mismatches") or []
        incidents.append({
            "key": "ap-config-parity",
            "severity": "warning",
            "title": "AP wireless configs have drifted apart",
            "detail": "; ".join(mism[:6]) + ("…" if len(mism) > 6 else ""),
        })
    for flap in data.get("flaps") or []:
        if muted(flap.get("mac"), flap.get("muted")):
            continue
        incidents.append({
            "key": "flapping-client:" + flap["mac"],
            "severity": "warning",
            "title": "Flapping client %s" % flap["mac"],
            "detail": "%d disconnects / %d connects on %s in the log window — check signal, "
                      "power or interference." % (flap["disconnects"], flap["connects"], flap["ap"]),
        })
    for p in data.get("problems") or []:
        if p.get("incident"):
            incidents.append({"key": p["key"][:80], "severity": p["severity"],
                              "title": p["title"][:160], "detail": p["detail"][:600]})
    return {"ok": True, "incidents": incidents}


LOG_LINE = re.compile(
    r"^(\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+.*hostapd[^:]*:\s+"
    r"(phy[^:]*|wlan[^:]*):\s+(AP-STA-CONNECTED|AP-STA-DISCONNECTED)\s+"
    r"([0-9A-Fa-f:]{17})(?:\s+auth_alg=(\S+))?", re.IGNORECASE)


def _events(cfg, limit=100):
    results = _gather(cfg)
    iface_ssid = {}
    events = []
    for host in cfg["hosts"]:
        res = results.get(host)
        if isinstance(res, Exception):
            continue
        ap = _build_ap(host, res)
        ap_name = ap["name"]
        for vap in ap["vaps"]:
            iface_ssid[vap["ifname"]] = vap["ssid"]
        for line in (ap.pop("_log") or "").splitlines():
            m = LOG_LINE.match(line.strip())
            if not m:
                continue
            try:
                ts = int(time.mktime(time.strptime(m.group(1), "%a %b %d %H:%M:%S %Y")))
            except ValueError:
                continue
            iface = m.group(2)
            connected = m.group(3) == "AP-STA-CONNECTED"
            mac = m.group(4).upper()
            events.append({
                "time": ts,
                "title": "Client connected" if connected else "Client disconnected",
                "severity": "info" if connected else "warning",
                "client": mac,
                "mac": mac,
                "ap": ap_name,
                "ssid": iface_ssid.get(iface, iface),
                "ifname": iface,
                "auth": m.group(5) or "",
                "wired": False,
            })
    events.sort(key=lambda e: e["time"], reverse=True)
    try:
        limit = max(1, min(int(limit), 300))
    except (TypeError, ValueError):
        limit = 100
    return {"ok": True, "events": events[:limit], "source": "openwrt-logread",
            "audit": ost.audit_log()[:50]}


# ── Per-AP actions (management mode, confirm + audit) ───────────────────────


def _target_host(cfg, payload):
    host = str(payload.get("ap") or "").strip()
    if host not in cfg["hosts"]:
        raise RuntimeError("Unknown access point — pick one from the list")
    return host


def _run_action(cfg, action, host, script, detail, extra_timeout=12):
    res = _apply_script(cfg, {host: script}, extra_timeout=extra_timeout).get(host) or \
        {"ok": False, "error": "no response"}
    ost.audit(action, host, detail, res.get("ok"), res.get("error"))
    out = {"ok": bool(res.get("ok")), "ap": host}
    if not res.get("ok"):
        out["error"] = res.get("error") or "action failed"
    return out


def _needs_confirm(message):
    return {"ok": False, "needs_confirm": True, "error": message}


def _ap_reboot(cfg, payload):
    _writable(cfg)
    host = _target_host(cfg, payload)
    if not payload.get("confirm"):
        return _needs_confirm("Rebooting %s disconnects all its clients for about a minute. "
                              "Send confirm:true." % host)
    out = _run_action(cfg, "ap-reboot", host, act.reboot_script(), "reboot")
    if out["ok"]:
        out["message"] = "%s is rebooting — back in about a minute." % host
    return out


def _client_kick(cfg, payload):
    _writable(cfg)
    host = _target_host(cfg, payload)
    try:
        mac = st.valid_mac(payload.get("mac"))
    except ValueError as exc:
        raise RuntimeError(str(exc))
    ban = st.clamp_int(payload.get("ban_seconds", 0), 0, 3600, 0)
    if not payload.get("confirm"):
        return _needs_confirm("Disconnect %s from %s%s? It will normally reconnect right away "
                              "(possibly to a better AP)." % (mac.upper(), host,
                                                              " and block it for %d s" % ban if ban else ""))
    out = _run_action(cfg, "client-kick", host, act.kick_script(mac, ban),
                      "client=%s ban=%ds" % (mac.upper(), ban))
    if out["ok"]:
        out["message"] = "%s disconnected." % mac.upper()
    return out


def _radio_restart(cfg, payload):
    _writable(cfg)
    host = _target_host(cfg, payload)
    try:
        radio = st.valid_radio(payload.get("radio"))
    except ValueError as exc:
        raise RuntimeError(str(exc))
    if not payload.get("confirm"):
        return _needs_confirm("Restart %s on %s? Its clients drop for ~10-30 s "
                              "(longer on a DFS channel)." % (radio, host))
    out = _run_action(cfg, "radio-restart", host, act.radio_restart_script(radio), "radio=%s" % radio)
    if out["ok"]:
        out["message"] = "%s on %s is restarting." % (radio, host)
    return out


def _ap_locate(cfg, payload):
    _writable(cfg)
    host = _target_host(cfg, payload)
    secs = st.clamp_int(payload.get("seconds", 30), 5, 300, 30)
    led = payload.get("led")
    if not led:
        raise RuntimeError("No LED reported by this access point")
    try:
        led = st.valid_led(led)
    except ValueError as exc:
        raise RuntimeError(str(exc))
    if not payload.get("confirm"):
        return _needs_confirm("Blink LED %s on %s for %d s?" % (led, host, secs))
    out = _run_action(cfg, "ap-locate", host, act.locate_script(led, secs), "led=%s seconds=%d" % (led, secs))
    if out["ok"]:
        out["message"] = "Blinking %s on %s for %d s." % (led, host, secs)
    return out


# ── Firmware update check (read-only, downloads.openwrt.org) ────────────────

FW_BASE = "https://downloads.openwrt.org/"
FW_TTL = 12 * 3600


def _http_json(url, limit=1 << 20, timeout=8):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "tuxwall-openwrt-plugin/0.5"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(limit + 1)
    if len(body) > limit:
        raise RuntimeError("response too large")
    return json.loads(body.decode("utf-8", "replace"))


TARGET_RE = re.compile(r"^[a-z0-9_-]{1,32}/[a-z0-9_-]{1,32}\Z")


def _fw_check(cfg, payload):
    _writable(cfg)
    if not payload.get("confirm"):
        return _needs_confirm("The router fetches the OpenWrt release index from downloads.openwrt.org "
                              "(nothing is installed). Send confirm:true.")
    force = bool(payload.get("refresh"))
    now = time.time()
    with ost.Locked():
        cache = (ost.load_state().get("fw") or {})
    if force or now - (cache.get("t") or 0) > FW_TTL:
        cache = {"t": now, "versions": None, "profiles": {}, "error": ""}
        try:
            cache["versions"] = _http_json(FW_BASE + ".versions.json", 1 << 16)
        except Exception as exc:
            cache["error"] = "release index unreachable: %s" % exc
    results = _gather(cfg, script='echo "@@BOARD"\nubus call system board 2>/dev/null || echo "{}"\necho "@@DONE"\n')
    aps = []
    deadline = now + 12
    for host in cfg["hosts"]:
        res = results.get(host)
        if isinstance(res, Exception) or res is None:
            aps.append({"ap": host, "error": str(res) if res else "no response"})
            continue
        board = _json(_sections(res).get("@@BOARD", "{}"))
        rel = board.get("release") or {}
        cur, target, bname = rel.get("version") or "", rel.get("target") or "", board.get("board_name") or ""
        entry = {"ap": host, "name": board.get("hostname") or host, "current": cur, "target": target,
                 "board": bname, "revision": rel.get("revision") or ""}
        if "SNAPSHOT" in cur.upper():
            entry["status"] = "snapshot"
            entry["note"] = "Snapshot build — no release to compare with."
        elif not cache.get("versions"):
            entry["status"] = "unknown"
            entry["note"] = cache.get("error") or "release index unavailable"
        else:
            cand = st.firmware_candidates(cur, cache["versions"])
            entry.update(cand)
            newest = cand.get("series") or cand.get("stable")
            entry["status"] = "update" if newest else ("current" if cand.get("comparable") else "unknown")
            for ver in [v for v in (cand.get("series"), cand.get("stable")) if v]:
                key = "%s|%s" % (ver, target)
                if key not in cache["profiles"] and TARGET_RE.match(target) and time.time() < deadline:
                    try:
                        prof = _http_json("%sreleases/%s/targets/%s/profiles.json" % (FW_BASE, ver, target),
                                          4 << 20)
                        devs = set()
                        for p in (prof.get("profiles") or {}).values():
                            # "*": a generic profile without a device list (x86, armsr)
                            devs.update(p.get("supported_devices") or ["*"])
                        cache["profiles"][key] = sorted(devs)
                    except Exception:
                        cache["profiles"][key] = None
                devs = cache["profiles"].get(key)
                entry.setdefault("image", {})[ver] = (
                    None if devs is None else True if bname in devs else None if "*" in devs else False)
        aps.append(entry)
    with ost.Locked():
        s = ost.load_state()
        s["fw"] = cache
        ost.save_state(s)
    ost.audit("fw-check", "all", "firmware release check", True)
    return {"ok": True, "aps": aps, "checked": int(cache.get("t") or now),
            "latest_stable": ((cache.get("versions") or {}).get("stable_version")),
            "note": "Read-only: compares each AP's release with downloads.openwrt.org. "
                    "Upgrade with sysupgrade / attended sysupgrade after reading the release notes."}


# ── SSH host-key re-trust ───────────────────────────────────────────────────

def _keyscan(cfg, host):
    """The AP's current host key(s), preferred type first."""
    argv = ["/usr/bin/ssh-keyscan", "-T", str(cfg["timeout"]), "-p", str(cfg["port"]),
            "-t", "ed25519,ecdsa,rsa", host]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=cfg["timeout"] + 8)
        text = proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        text = ""
    keys = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#"):
            pins = ost.parse_pins("%s %s %s" % (host, parts[1], parts[2])).get(host) or []
            keys.extend(pins)
    order = {"ssh-ed25519": 0}
    keys.sort(key=lambda k: order.get(k[0], 1 if k[0].startswith("ecdsa") else 2))
    return keys


def _hostkey_retrust(cfg, payload):
    host = _target_host(cfg, payload)
    keys = _keyscan(cfg, host)
    if not keys:
        raise RuntimeError("Could not read the host key of %s (is SSH reachable?)" % host)
    ktype, b64 = keys[0]
    fp = ost.fingerprint(b64)
    old = (ost.effective_pins(cfg.get("host_keys")).get(host) or {}).get("keys") or []
    info = {"ap": host, "type": ktype, "fingerprint": fp,
            "pinned": [{"type": t, "fp": ost.fingerprint(b)} for t, b in old]}
    if not payload.get("confirm"):
        return dict(info, ok=False, needs_confirm=True,
                    error="Verify on the AP's console (e.g. `dropbearkey -y -f /etc/dropbear/"
                          "dropbear_ed25519_host_key`) that its key is %s, then confirm." % fp)
    if str(payload.get("fingerprint") or "") != fp:
        # audited by handle() ("rejected")
        raise RuntimeError("The key %s now presents (%s) is not the one you confirmed — not trusted. "
                           "Review the fingerprint again." % (host, fp))
    ost.replace_pin(host, [(ktype, b64)])
    pins = ost.parse_pins(cfg.get("host_keys"))
    pins[host] = [(ktype, b64)]
    ost.audit("hostkey-retrust", host, "pinned %s %s" % (ktype, fp), True)
    return dict(info, ok=True, save_config=ost.format_pins(pins),
                message="Trusted the new host key of %s (%s)." % (host, fp))


def _history(cfg):
    s = ost.load_state()
    hist = s.get("history") or []
    hosts = set(cfg["hosts"])
    for sample in hist:
        sample["aps"] = {h: v for h, v in (sample.get("aps") or {}).items() if h in hosts}
        sample["radios"] = {k: v for k, v in (sample.get("radios") or {}).items() if k.split("|")[0] in hosts}
    return {"ok": True, "history": hist, "interval": st.HISTORY_MIN_GAP, "span": st.HISTORY_SECONDS,
            "persistent": False, "state_ok": bool(ost.state_dir()),
            "audit": ost.audit_log()[:50]}


AUDITED = {
    "wlan-save": ("band", "ssid", "new_ssid", "encryption", "network", "disabled"),
    "wlan-add": ("band", "ssid", "encryption", "network"),
    "wlan-delete": ("band", "ssid"),
    "radio-channel": ("ap", "band", "channel"),
    "vlan-add": ("vlan", "name", "ports"),
    "vlan-save": ("vlan", "ports"),
    "vlan-delete": ("vlan",),
}


def _audit_existing(action, payload, result):
    """Audit line for the multi-AP SSID/VLAN/channel changes (never keys)."""
    if action not in AUDITED or not payload.get("confirm") or result.get("needs_confirm"):
        return
    detail = " ".join("%s=%s" % (k, str(payload.get(k))[:40]) for k in AUDITED[action]
                      if payload.get(k) not in (None, ""))
    errs = "; ".join("%s: %s" % (h, r.get("error")) for h, r in (result.get("results") or {}).items()
                     if isinstance(r, dict) and not r.get("ok"))
    ost.audit(action, str(payload.get("ap") or "all"), detail, bool(result.get("ok")),
              errs or result.get("error") or "")


ACTIONS = {
    "ap-reboot": _ap_reboot,
    "client-kick": _client_kick,
    "radio-restart": _radio_restart,
    "ap-locate": _ap_locate,
    "fw-check": _fw_check,
    "hostkey-retrust": _hostkey_retrust,
}


def _legacy_write(cfg, action, payload):
    return {
        "wlan-save": _wlan_save, "wlan-add": _wlan_add, "wlan-delete": _wlan_delete,
        "radio-channel": _radio_channel, "vlan-add": _vlan_add, "vlan-save": _vlan_save,
        "vlan-delete": _vlan_delete,
    }[action](cfg, payload)


# Lease names handed over by the tuxwall root parent (it queries Kea -
# the demoted plugin worker cannot reach the control socket). Set per
# request in handle(); takes priority over every local source.
_PASSED_LEASES = {}


def handle(req):
    global _PASSED_LEASES
    _PASSED_LEASES = req.get("leases") or {}
    cfg = _cfg(req)
    action = req.get("action") or ""
    try:
        if not cfg["hosts"]:
            return {"ok": False, "configured": False,
                    "error": "No access points configured — add AP IPs in the plugin settings."}
        if action == "test":
            return _test(cfg)
        if action == "history":
            return _history(cfg)
        if action in ACTIONS:
            payload = req.get("payload") or {}
            try:
                return ACTIONS[action](cfg, payload)
            except Exception as exc:
                if payload.get("confirm") and "management is disabled" not in str(exc):
                    ost.audit(action, str(payload.get("ap") or ""), "rejected", False, str(exc))
                raise
        if action in AUDITED:
            payload = req.get("payload") or {}
            result = _legacy_write(cfg, action, payload)
            try:
                _audit_existing(action, payload, result)
            except Exception:
                pass
            return result
        if action == "rf":
            return _rf(cfg)
        if action == "wlan-list":
            return _wlan_list(cfg)
        if action == "vlan-list":
            return _vlan_list(cfg)
        if action == "parity":
            results = _gather(cfg)
            uci_by_ap = {}
            for host in cfg["hosts"]:
                res = results.get(host)
                if isinstance(res, Exception) or res is None:
                    continue
                ap = _build_ap(host, res)
                uci_by_ap[ap["name"]] = ap.pop("_uci_wireless", "")
            return {"ok": True, **_parity(uci_by_ap)}
        if action == "incidents":
            return _incidents(cfg)
        if action == "events":
            return _events(cfg, (req.get("payload") or {}).get("limit") or 100)
        if action in ("overview", "refresh", ""):
            return _overview(cfg)
        return {"ok": False, "error": "Unknown action: %s" % action}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
