"""Pure parsers and calculations for the OpenWrt plugin (no I/O).

Everything here works on text the APs returned (iw, /proc, /sys, ubus) or
on plain dicts, so it is unit-tested with sanitised fixtures
(tests/test_openwrt.py).
"""
import re
import time

# ── Validation (anything that ends up in a remote shell command) ────────────

MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\Z")
RADIO_RE = re.compile(r"^[A-Za-z0-9_]{1,32}\Z")
LED_RE = re.compile(r"^[A-Za-z0-9_:.+-]{1,64}\Z")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}\Z")
KEYTYPE_RE = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|rsa-sha2-(256|512))\Z")
B64_RE = re.compile(r"^[A-Za-z0-9+/]{16,8192}={0,2}\Z")


def valid_mac(value):
    value = str(value or "").strip()
    if not MAC_RE.match(value):
        raise ValueError("invalid client MAC address")
    return value.lower()


def valid_radio(value):
    value = str(value or "").strip()
    if not RADIO_RE.match(value):
        raise ValueError("invalid radio name")
    return value


def valid_led(value):
    value = str(value or "").strip()
    if not LED_RE.match(value) or value in (".", "..") or ".." in value:
        raise ValueError("invalid LED name")
    return value


def valid_host(value):
    value = str(value or "").strip()
    if not HOST_RE.match(value):
        raise ValueError("invalid host")
    return value


def clamp_int(value, lo, hi, default):
    try:
        v = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def shell_quote(value):
    return "'" + str(value).replace("'", "'\\''") + "'"


# ── Small helpers ───────────────────────────────────────────────────────────

def _num(text):
    try:
        return int(text)
    except (TypeError, ValueError):
        try:
            return float(text)
        except (TypeError, ValueError):
            return None


def band_of_freq(freq):
    try:
        f = int(freq)
    except (TypeError, ValueError):
        return ""
    if 2400 <= f < 2500:
        return "2g"
    if 5925 <= f <= 7125:
        return "6g"
    if 4900 <= f < 5925:
        return "5g"
    if f > 50000:
        return "60g"
    return ""


def channel_of_freq(freq):
    try:
        f = int(freq)
    except (TypeError, ValueError):
        return None
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5955 <= f <= 7115:
        return (f - 5950) // 5
    if 5000 <= f < 5925:
        return (f - 5000) // 5
    return None


# ── iw dev ──────────────────────────────────────────────────────────────────

IWDEV_PHY = re.compile(r"^phy#(\d+)")
IWDEV_IF = re.compile(r"^\s+Interface\s+(\S+)")
IWDEV_CHAN = re.compile(
    r"^\s+channel\s+(\d+)\s+\((\d+)\s*MHz\)(?:,\s*width:\s*(\d+)\s*MHz)?(?:,\s*center1:\s*(\d+)\s*MHz)?")
IWDEV_TXP = re.compile(r"^\s+txpower\s+([0-9.]+)\s*dBm")
IWDEV_TYPE = re.compile(r"^\s+type\s+(\S+)")


def parse_iw_dev(text):
    """`iw dev` -> {ifname: {phy, type, channel, freq, width, center1, txpower}}."""
    out = {}
    phy = None
    cur = None
    for line in (text or "").splitlines():
        m = IWDEV_PHY.match(line)
        if m:
            phy = "phy" + m.group(1)
            cur = None
            continue
        m = IWDEV_IF.match(line)
        if m:
            cur = {"phy": phy, "type": "", "channel": None, "freq": None,
                   "width": None, "center1": None, "txpower": None}
            out[m.group(1)] = cur
            continue
        if cur is None:
            continue
        m = IWDEV_CHAN.match(line)
        if m:
            cur["channel"] = int(m.group(1))
            cur["freq"] = int(m.group(2))
            cur["width"] = int(m.group(3)) if m.group(3) else 20
            cur["center1"] = int(m.group(4)) if m.group(4) else int(m.group(2))
            continue
        m = IWDEV_TXP.match(line)
        if m:
            cur["txpower"] = float(m.group(1))
            continue
        m = IWDEV_TYPE.match(line)
        if m:
            cur["type"] = m.group(1)
    return out


# ── iw station dump ─────────────────────────────────────────────────────────

STA_HEAD = re.compile(r"^Station\s+([0-9A-Fa-f:]{17})\s*\(on\s+(\S+)\)")
STA_FIELD = re.compile(r"^\s+([A-Za-z][A-Za-z0-9 /\[\]._-]*?):\s*(.*)$")


def parse_bitrate(text):
    """iw "tx bitrate" value -> {mbps, std, mcs, nss, width, gi}.

    std: eht | he | vht | ht | legacy. HT MCS indexes encode streams
    (MCS 15 = 2 streams, MCS 7 per stream)."""
    text = str(text or "").strip()
    out = {"mbps": None, "std": "legacy", "mcs": None, "nss": None, "width": 20, "gi": ""}
    m = re.match(r"^([0-9.]+)\s*MBit/s", text)
    if m:
        out["mbps"] = round(float(m.group(1)), 1)
    m = re.search(r"\b(\d+)MHz\b", text)
    if m:
        out["width"] = int(m.group(1))
    for std in ("EHT", "HE", "VHT"):
        m = re.search(r"\b%s-MCS\s+(\d+)" % std, text)
        if m:
            out["std"] = std.lower()
            out["mcs"] = int(m.group(1))
            n = re.search(r"\b%s-NSS\s+(\d+)" % std, text)
            out["nss"] = int(n.group(1)) if n else None
            g = re.search(r"\b%s-GI\s+(\S+)" % std, text)
            if g:
                out["gi"] = g.group(1)
            break
    else:
        m = re.search(r"(?<![A-Z-])MCS\s+(\d+)", text)
        if m:
            idx = int(m.group(1))
            out["std"] = "ht"
            out["mcs"] = idx % 8
            out["nss"] = idx // 8 + 1
    if not out["gi"] and "short GI" in text:
        out["gi"] = "short"
    if "VHT" in text and out["std"] == "legacy":
        out["std"] = "vht"
    return out


def _dbm(value):
    m = re.match(r"^\s*(-?\d+)", str(value or ""))
    return int(m.group(1)) if m else None


def _ms(value):
    m = re.match(r"^\s*(\d+)\s*ms", str(value or ""))
    return int(m.group(1)) if m else None


def parse_station_dump(text):
    """`iw dev X station dump` -> {MAC: {...}} (MAC upper-case)."""
    out = {}
    cur = None
    for line in (text or "").splitlines():
        m = STA_HEAD.match(line)
        if m:
            cur = {"ifname": m.group(2)}
            out[m.group(1).upper()] = cur
            continue
        if cur is None:
            continue
        m = STA_FIELD.match(line)
        if not m:
            continue
        key, val = m.group(1).strip().lower(), m.group(2).strip()
        if key == "inactive time":
            cur["inactive_ms"] = _ms(val)
        elif key in ("rx bytes", "tx bytes", "rx packets", "tx packets", "tx retries", "tx failed"):
            cur[key.replace(" ", "_")] = _num(val)
        elif key == "signal":
            cur["signal"] = _dbm(val)
        elif key == "signal avg":
            cur["signal_avg"] = _dbm(val)
        elif key == "tx bitrate":
            cur["tx_bitrate"] = parse_bitrate(val)
        elif key == "rx bitrate":
            cur["rx_bitrate"] = parse_bitrate(val)
        elif key == "connected time":
            mm = re.match(r"^(\d+)", val)
            cur["connected_s"] = int(mm.group(1)) if mm else None
        elif key == "expected throughput":
            mm = re.match(r"^([0-9.]+)", val)
            cur["expected_mbps"] = round(float(mm.group(1)), 1) if mm else None
        elif key == "authorized":
            cur["authorized"] = val == "yes"
    return out


# ── iw survey dump ──────────────────────────────────────────────────────────

SURVEY_MAP = {
    "channel active time": "active",
    "channel busy time": "busy",
    "channel receive time": "rx",
    "channel bss receive time": "bss_rx",
    "channel transmit time": "tx",
}


def parse_survey(text):
    """`iw dev X survey dump` -> list of {freq, in_use, noise, active, busy, rx, bss_rx, tx}."""
    out = []
    cur = None
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith("Survey data from"):
            cur = {"freq": None, "in_use": False, "noise": None}
            out.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"^frequency:\s*(\d+)\s*MHz(\s*\[in use\])?", s)
        if m:
            cur["freq"] = int(m.group(1))
            cur["in_use"] = bool(m.group(2))
            continue
        m = re.match(r"^noise:\s*(-?\d+)\s*dBm", s)
        if m:
            cur["noise"] = int(m.group(1))
            continue
        m = re.match(r"^([a-zA-Z ]+?):\s*(\d+)\s*ms", s)
        if m and m.group(1).lower() in SURVEY_MAP:
            cur[SURVEY_MAP[m.group(1).lower()]] = int(m.group(2))
    return out


def survey_in_use(text):
    for s in parse_survey(text):
        if s.get("in_use"):
            return s
    return None


def airtime(prev, cur, min_active_ms=1000):
    """Channel utilisation between two in-use survey readings.

    Returns {busy, rx, tx, obss, basis} in percent, or None when the
    counters went backwards (radio restart / reboot) or the window is too
    small. Without `prev`, the cumulative counters since the radio came up
    are used (basis "since-up")."""
    if not cur or not cur.get("active"):
        return None
    if prev and prev.get("freq") == cur.get("freq") and prev.get("active") is not None:
        d = {k: (cur.get(k) or 0) - (prev.get(k) or 0) for k in ("active", "busy", "rx", "bss_rx", "tx")}
        basis = "interval"
        if d["active"] < min_active_ms or any(v < 0 for v in d.values()):
            d = None
    else:
        d = None
    if d is None:
        d = {k: cur.get(k) or 0 for k in ("active", "busy", "rx", "bss_rx", "tx")}
        basis = "since-up"
        if d["active"] < min_active_ms:
            return None
    act = float(d["active"])

    def pct(v):
        return round(max(0.0, min(100.0, 100.0 * v / act)), 1)

    other = d["rx"] - d["bss_rx"] if d["bss_rx"] else None
    return {"busy": pct(d["busy"]), "rx": pct(d["rx"]), "tx": pct(d["tx"]),
            "obss": pct(other) if other is not None and other >= 0 else None,
            "basis": basis}


def interference_hint(air, noise):
    """Short human hint for a radio's channel conditions."""
    hints = []
    if noise is not None and noise > -85:
        hints.append("high noise floor (%d dBm)" % noise)
    if air:
        busy = air.get("busy") or 0
        own = (air.get("tx") or 0) + max(0.0, (air.get("rx") or 0) - (air.get("obss") or 0))
        if busy >= 80:
            hints.append("channel congested (%d%% busy)" % busy)
        elif busy >= 60:
            hints.append("channel busy (%d%%)" % busy)
        if air.get("obss") is not None and air["obss"] >= 25:
            hints.append("neighbouring networks use %d%% of airtime" % air["obss"])
        elif busy >= 40 and own < busy * 0.4:
            hints.append("most airtime is used by other devices or interference")
    return "; ".join(hints) or "clean"


# ── Health (/proc, /sys, ubus system info) ──────────────────────────────────

def parse_thermal(text):
    """Lines "<zone> <type> <millidegC>" -> [{name, type, temp}] (°C)."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        v = _num(parts[-1])
        if v is None:
            continue
        temp = v / 1000.0 if abs(v) > 200 else float(v)
        if -40 <= temp <= 150:
            out.append({"name": parts[0], "type": " ".join(parts[1:-1]), "temp": round(temp, 1)})
    return out


def cpu_temp(sensors):
    """Best CPU/SoC temperature from the sensor list."""
    pref = [s for s in sensors if re.search(r"cpu|soc|thermal", s["type"], re.I)]
    pick = pref or sensors
    return max((s["temp"] for s in pick), default=None)


def parse_proc_stat(line):
    """First /proc/stat line -> (total, idle) jiffies, or None."""
    parts = (line or "").split()
    if len(parts) < 5 or parts[0] != "cpu":
        return None
    vals = [int(x) for x in parts[1:] if x.isdigit()]
    if len(vals) < 4:
        return None
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    return (sum(vals[:8]), idle)


def cpu_percent(prev, cur):
    if not prev or not cur:
        return None
    dt, di = cur[0] - prev[0], cur[1] - prev[1]
    if dt <= 0 or di < 0:
        return None
    return round(max(0.0, min(100.0, 100.0 * (dt - di) / dt)), 1)


def health(info, board, nproc, sensors, cpu_pct=None):
    """ubus system info/board + extras -> health dict for the UI."""
    info = info or {}
    board = board or {}
    load_raw = info.get("load") or info.get("loadavg") or []
    load = [round(x / 65536.0, 2) for x in load_raw[:3] if isinstance(x, (int, float))]
    mem = info.get("memory") or {}
    total = mem.get("total") or 0
    avail = mem.get("available")
    if avail is None:
        avail = (mem.get("free") or 0) + (mem.get("buffered") or 0) + (mem.get("cached") or 0)
    mem_pct = round(100.0 * (total - avail) / total, 1) if total else None
    root = info.get("root") or {}
    storage = None
    if root.get("total"):
        free_kb = root.get("avail", root.get("free")) or 0
        storage = {"total_kb": root["total"], "free_kb": free_kb,
                   "free_pct": round(100.0 * free_kb / root["total"], 1)}
    try:
        cores = max(1, int(nproc))
    except (TypeError, ValueError):
        cores = None
    rel = board.get("release") or {}
    return {
        "load": load,
        "cores": cores,
        "load_pct": round(100.0 * load[0] / cores, 1) if load and cores else None,
        "cpu_pct": cpu_pct,
        "mem_pct": mem_pct,
        "mem_total_mb": round(total / 1048576.0) if total else None,
        "temp": cpu_temp(sensors) if sensors else None,
        "sensors": sensors or [],
        "uptime_s": int(info.get("uptime") or 0),
        "release": rel.get("version") or "",
        "revision": rel.get("revision") or "",
        "target": rel.get("target") or "",
        "kernel": board.get("kernel") or "",
        "board_name": board.get("board_name") or "",
        "storage": storage,
    }


def parse_leds(text):
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if parts and LED_RE.match(parts[0]):
            out.append({"name": parts[0], "trigger": parts[1] if len(parts) > 1 else ""})
    return out


SIMPLE_TRIGGERS = ("none", "default-on", "heartbeat", "timer", "")


def pick_led(leds):
    """LED to blink for "locate": prefer a status/power/system LED with a
    trigger that restores cleanly."""
    def score(led):
        n = led["name"].lower()
        s = 0
        if re.search(r"status|power|sys|led", n):
            s += 4
        if led.get("trigger") in SIMPLE_TRIGGERS:
            s += 2
        if re.search(r"wlan|wifi|phy|lan|wan|usb|eth", n):
            s -= 3
        return s
    leds = [led for led in leds or [] if led.get("name")]
    if not leds:
        return None
    return sorted(leds, key=lambda led: (-score(led), led["name"]))[0]["name"]


# ── Client link quality ─────────────────────────────────────────────────────

STD_LABEL = {"eht": "Wi-Fi 7", "he": "Wi-Fi 6", "vht": "Wi-Fi 5", "ht": "Wi-Fi 4", "legacy": "legacy"}


def wifi_standard(caps, tx_rate, rx_rate):
    """Standard from hostapd capability flags, else from the rate info."""
    caps = caps or {}
    for key in ("eht", "he", "vht", "ht"):
        if caps.get(key) is True:
            return key
    order = ["legacy", "ht", "vht", "he", "eht"]
    best = "legacy"
    for r in (tx_rate, rx_rate):
        if r and r.get("std") in order and order.index(r["std"]) > order.index(best):
            best = r["std"]
    return best if (tx_rate or rx_rate) else None


def tx_stats(prev, cur, min_packets=300):
    """Failed / retried transmission share between two station readings.

    Falls back to the totals since association when there is no previous
    reading (or counters reset)."""
    if not cur or cur.get("tx_packets") is None:
        return None
    basis = "interval"
    d = None
    if prev and prev.get("tx_packets") is not None:
        d = {k: (cur.get(k) or 0) - (prev.get(k) or 0) for k in ("tx_packets", "tx_failed", "tx_retries")}
        if any(v < 0 for v in d.values()):
            d = None
    if d is None:
        d = {k: cur.get(k) or 0 for k in ("tx_packets", "tx_failed", "tx_retries")}
        basis = "since-connect"
    pk = d["tx_packets"]
    if pk <= 0:
        return {"packets": 0, "failed_pct": None, "retry_pct": None, "basis": basis, "enough": False}
    return {"packets": pk,
            "failed_pct": round(min(100.0, 100.0 * d["tx_failed"] / pk), 1),
            "retry_pct": round(min(100.0, 100.0 * d["tx_retries"] / pk), 1),
            "basis": basis, "enough": pk >= min_packets}


GRADE_RANK = {"good": 0, "fair": 1, "poor": 2}


def grade_client(signal, noise, tx):
    """(grade, reasons) — worst of signal, SNR and failed transmissions."""
    grade, reasons = "good", []

    def worse(g, why):
        nonlocal grade
        if GRADE_RANK[g] > GRADE_RANK[grade]:
            grade = g
        reasons.append(why)

    if signal is not None:
        if signal <= -75:
            worse("poor", "very weak signal (%d dBm)" % signal)
        elif signal <= -68:
            worse("fair", "weak signal (%d dBm)" % signal)
    if signal is not None and noise is not None:
        snr = signal - noise
        if snr < 15:
            worse("poor", "low SNR (%d dB)" % snr)
        elif snr < 25:
            worse("fair", "modest SNR (%d dB)" % snr)
    # only a measured interval counts: totals since association mix in old
    # history, and some drivers (mt76) report retries as failures there
    if tx and tx.get("enough") and tx.get("basis") == "interval" and tx.get("failed_pct") is not None:
        if tx["failed_pct"] >= 25:
            worse("poor", "%.0f%% of transmissions failed" % tx["failed_pct"])
        elif tx["failed_pct"] >= 10:
            worse("fair", "%.0f%% of transmissions failed" % tx["failed_pct"])
    if signal is None and not reasons:
        return None, ["no signal data"]
    if not reasons:
        reasons.append("strong signal, clean link")
    return grade, reasons


# ── Channel overlap between our own radios ──────────────────────────────────

def freq_range(radio):
    """(low, high) MHz occupied by a radio, from iw's center1 + width."""
    c = radio.get("center1") or radio.get("freq")
    w = radio.get("width_mhz") or radio.get("width") or 20
    if not c:
        return None
    try:
        c, w = int(c), int(w)
    except (TypeError, ValueError):
        return None
    return (c - w / 2.0, c + w / 2.0)


def overlaps(radios):
    """Pairs of radios on DIFFERENT APs whose occupied spectrum overlaps.

    radios: [{ap, radio, band, channel, freq, center1, width_mhz}]."""
    out = []
    for i, a in enumerate(radios):
        ra = freq_range(a)
        if not ra:
            continue
        for b in radios[i + 1:]:
            if b["ap"] == a["ap"] or b.get("band") != a.get("band"):
                continue
            rb = freq_range(b)
            if not rb:
                continue
            if ra[0] < rb[1] and rb[0] < ra[1]:
                out.append({"band": a.get("band"), "a": a["ap"], "a_radio": a["radio"],
                            "a_channel": a.get("channel"), "b": b["ap"], "b_radio": b["radio"],
                            "b_channel": b.get("channel"),
                            "co_channel": a.get("freq") == b.get("freq")})
    return out


# ── History ring buffer ─────────────────────────────────────────────────────

HISTORY_SECONDS = 24 * 3600
HISTORY_MAX = 320
HISTORY_MIN_GAP = 240
HISTORY_MAX_APS = 16
HISTORY_MAX_RADIOS = 48


def history_append(history, sample, now=None):
    """Append a sample when the last one is older than HISTORY_MIN_GAP, then
    trim to 24 h and HISTORY_MAX entries. Returns (history, appended)."""
    now = now if now is not None else time.time()
    history = [s for s in (history or []) if isinstance(s, dict) and isinstance(s.get("t"), (int, float))]
    appended = False
    if not history or sample["t"] - history[-1]["t"] >= HISTORY_MIN_GAP:
        aps = dict(list((sample.get("aps") or {}).items())[:HISTORY_MAX_APS])
        radios = dict(list((sample.get("radios") or {}).items())[:HISTORY_MAX_RADIOS])
        history.append({"t": int(sample["t"]), "aps": aps, "radios": radios})
        appended = True
    cutoff = now - HISTORY_SECONDS
    history = [s for s in history if s["t"] >= cutoff][-HISTORY_MAX:]
    return history, appended


def rate(prev, cur, dt):
    """Bytes/s between two counters, None on reset or bad window."""
    if prev is None or cur is None or not dt or dt <= 0:
        return None
    d = cur - prev
    if d < 0:
        return None
    return int(d / dt)


# ── Problem rules ───────────────────────────────────────────────────────────

CONGESTED_PCT = 70
STICKY_WEAK_DBM = -75
STICKY_BETTER_DB = 10
STICKY_WINDOW_S = 30 * 60
FAILED_POOR_PCT = 25
FAILED_MIN_PACKETS = 500


def congested_radios(history, current, min_samples=2, window=3):
    """Radios whose busy % averaged over the last `window` history samples
    (needs >= min_samples) is >= CONGESTED_PCT. current: {key: busy}."""
    out = []
    for key, busy in (current or {}).items():
        vals = [s["radios"][key]["b"] for s in (history or [])[-window:]
                if isinstance((s.get("radios") or {}).get(key), dict)
                and isinstance(s["radios"][key].get("b"), (int, float))]
        if len(vals) >= min_samples:
            avg = sum(vals) / len(vals)
            if avg >= CONGESTED_PCT:
                out.append({"key": key, "avg": round(avg, 1), "now": busy, "samples": len(vals)})
    return out


def high_failed(clients):
    return [c for c in clients
            if (c.get("tx") or {}).get("basis") == "interval"
            and (c["tx"].get("packets") or 0) >= FAILED_MIN_PACKETS
            and (c["tx"].get("failed_pct") or 0) >= FAILED_POOR_PCT]


def update_sightings(sightings, clients, now):
    """Remember, per client, the best recent signal on each AP."""
    sightings = dict(sightings or {})
    for c in clients:
        sig = c.get("signal_avg", c.get("signal"))
        if not c.get("mac") or not isinstance(sig, int):
            continue
        per = dict(sightings.get(c["mac"]) or {})
        per[c["ap"]] = [sig, int(now)]
        sightings[c["mac"]] = per
    cutoff = now - STICKY_WINDOW_S
    out = {}
    for mac, per in sightings.items():
        per = {ap: v for ap, v in per.items() if isinstance(v, list) and len(v) == 2 and v[1] >= cutoff}
        if per:
            out[mac] = per
    if len(out) > 2000:
        out = dict(sorted(out.items(), key=lambda kv: -max(v[1] for v in kv[1].values()))[:2000])
    return out


def sticky_clients(clients, sightings, now):
    """Clients with a very weak signal on their current AP that had a much
    better link on another AP within the last 30 minutes."""
    out = []
    for c in clients:
        sig = c.get("signal_avg", c.get("signal"))
        if not isinstance(sig, int) or sig > STICKY_WEAK_DBM:
            continue
        for ap, (osig, ts) in (sightings.get(c.get("mac")) or {}).items():
            if ap == c.get("ap") or now - ts > STICKY_WINDOW_S:
                continue
            if osig >= sig + STICKY_BETTER_DB:
                out.append({"mac": c["mac"], "name": c.get("name") or c["mac"], "ap": c.get("ap"),
                            "signal": sig, "better_ap": ap, "better_signal": osig,
                            "minutes_ago": int((now - ts) // 60)})
                break
    return out


# ── Firmware release comparison ─────────────────────────────────────────────

def version_key(v):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?$", str(v or "").strip())
    if not m:
        return None
    major, minor, patch, rc = m.groups()
    return (int(major), int(minor), int(patch), 0 if rc else 1, int(rc or 0))


def firmware_candidates(current, versions):
    """Newer releases for `current` from downloads.openwrt.org/.versions.json:
    {series: latest in the same major.minor, stable: latest stable}."""
    cur = version_key(current)
    if not cur:
        return {"comparable": False}
    rcs_ok = cur[3] == 0
    vlist = [v for v in (versions or {}).get("versions_list") or [] if version_key(v)]
    same = [v for v in vlist if version_key(v)[:2] == cur[:2]
            and (rcs_ok or version_key(v)[3] == 1) and version_key(v) > cur]
    series = max(same, key=version_key) if same else None
    stable = (versions or {}).get("stable_version")
    stable_newer = stable if version_key(stable) and version_key(stable) > cur and \
        version_key(stable)[:2] != cur[:2] else None
    return {"comparable": True, "series": series, "stable": stable_newer,
            "latest_stable": stable}
