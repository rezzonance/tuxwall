"""Traffic shaping (CAKE on WAN + IFB), speed tests and bufferbloat
(Bandwidth > Traffic Shaping). Moved out of api_server.py unchanged (3.6.0
split); api_server.py serves the /api/sqm routes and starts the statistics
collector (start_sqm_stats) from main().
"""
import errno
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
from collections import OrderedDict, deque

# Still in api_server.py, handed in by bind() when it imports this module:
# it runs as __main__, so importing it from here would load a second copy of
# the whole API.
TUXWALL_VERSION = ""
LATENCY_TARGET = ""
BandwidthMonitor = None
_bw_kib = None
_bw_uint = None
_detect_wan_iface = None
_latency_monitor = None          # () -> api_server's LatencyMonitor, or None before it started


def bind(version, latency_target, latency_monitor, detect_wan_iface, bandwidth_monitor, bw_kib, bw_uint):
    global TUXWALL_VERSION, LATENCY_TARGET, _latency_monitor, _detect_wan_iface, BandwidthMonitor, _bw_kib, _bw_uint
    TUXWALL_VERSION, LATENCY_TARGET = version, latency_target
    _latency_monitor, _detect_wan_iface = latency_monitor, detect_wan_iface
    BandwidthMonitor, _bw_kib, _bw_uint = bandwidth_monitor, bw_kib, bw_uint


SQM_CONF = "/etc/tuxwall/sqm.conf"
SQM_SCRIPT = "/usr/local/sbin/tuxwall-sqm.sh"
SQM_DEFAULTS = {"wan": "", "ifb": "ifb4wan", "up_mbit": 285, "down_mbit": 1850}
# The line's framing for CAKE (sqm.conf LINK=, 3.7.0): "" = tuxwall-sqm.sh's default
# "overhead 18 mpu 64" (DOCSIS cable, the only value before 3.7.0); one of CAKE's link
# keywords (tc-cake(8)); or "custom" with OVERHEAD= (-64..256) and MPU= (0..256).
# Must match the case list in tuxwall-sqm.sh (tools/sqm_check.py compares them).
SQM_LINK_TYPES = ("docsis", "ethernet", "bridged-ptm", "pppoe-ptm", "pppoe-vcmux", "pppoe-llcsnap",
                  "bridged-vcmux", "bridged-llcsnap", "pppoa-vcmux", "pppoa-llc", "ipoa-vcmux",
                  "ipoa-llcsnap", "conservative", "raw", "custom")


# The guided test runs on the built-in engine (Cloudflare's speed test
# service, python3 stdlib only - see SQM_CF_BASE). Ookla's speedtest CLI is
# an optional second engine: proprietary, under Ookla's own licence, NOT in
# the Ubuntu archives and never shipped with TuxWall - scripts/install-
# speedtest.sh fetches the official tarball from Ookla on this router, only
# when an administrator asks for it (the installer's --with-ookla, or by
# hand; the package never downloads it). Offered only when the binary is
# present.
SQM_SPEEDTEST_INSTALL = "sudo bash /var/www/html/scripts/install-speedtest.sh"
SQM_SPEEDTEST_HINT = ("Ookla (optional — best for multi-gigabit lines) isn't installed. TuxWall doesn't ship it; "
                      "to add it, run on the router: `%s` — it shows Ookla's licence first." % SQM_SPEEDTEST_INSTALL)
# Ookla's CLI asks whoever runs it to accept Ookla's licence (EULA) and
# privacy policy (GDPR). TuxWall never accepts them on anyone's behalf: an
# administrator accepts them once in Bandwidth > Traffic Shaping (the Ookla
# engine's dialog -> POST /api/sqm/ookla/accept), recorded in
# SQM_OOKLA_ACCEPT_FILE (who, when, TuxWall + CLI version; root 0600). Only
# then does the engine run, with --accept-license --accept-gdpr; before that
# a start is refused (409). The built-in engine needs none of this.
SQM_OOKLA_ACCEPT_FILE = "/var/lib/tuxwall/ookla-acceptance.json"
SQM_OOKLA_EULA_URL = "https://www.speedtest.net/about/eula"
SQM_OOKLA_PRIVACY_URL = "https://www.speedtest.net/about/privacy"
SQM_OOKLA_NOT_ACCEPTED = ("Ookla's licence and privacy terms have not been accepted on this router. An administrator "
                          "accepts them once in Bandwidth > Traffic Shaping (choose the Ookla engine). "
                          "The built-in test needs nothing.")


def sqm_speedtest_available():
    return shutil.which("speedtest") is not None


def sqm_ookla_acceptance():
    """The recorded acceptance of Ookla's terms (dict) or None."""
    try:
        with open(SQM_OOKLA_ACCEPT_FILE, "rb") as f:
            raw = f.read(4097)
        if len(raw) > 4096:
            return None
        doc = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if (not isinstance(doc, dict) or doc.get("v") != 1 or doc.get("accepted") is not True
            or not isinstance(doc.get("by"), str) or not doc["by"] or not isinstance(doc.get("ts"), (int, float))):
        return None
    return doc


def sqm_ookla_state():
    """Acceptance as the dashboard sees it (GET /api/sqm): no user names."""
    acc = sqm_ookla_acceptance()
    return {"accepted": acc is not None, "accepted_at": acc.get("at") if acc else None,
            "eula": SQM_OOKLA_EULA_URL, "privacy": SQM_OOKLA_PRIVACY_URL}


def sqm_ookla_options(body, raw=b""):
    """POST /api/sqm/ookla/accept body: {"accept": true} records the
    acceptance, {"accept": false} withdraws it. Anything else -> ValueError."""
    if raw and raw.strip() and not (isinstance(body, dict) and body):
        raise ValueError("Body must be a JSON object")
    body = body if isinstance(body, dict) else {}
    extra = sorted(str(k) for k in set(body) - {"accept"})
    if extra:
        raise ValueError("Unknown field: %s" % ", ".join(k[:20] for k in extra[:3]))
    if not isinstance(body.get("accept"), bool):
        raise ValueError("accept must be true or false")
    return body["accept"]


def _sqm_ookla_cli_version():
    """First line of `speedtest --version` (prints the version, runs no test)."""
    if not sqm_speedtest_available():
        return None
    try:
        proc = subprocess.run(["speedtest", "--version"], capture_output=True, text=True, timeout=5,
                              env=dict(os.environ, HOME=os.environ.get("HOME") or "/root"))
        line = (proc.stdout or "").strip().splitlines()
        return line[0][:80] if proc.returncode == 0 and line else None
    except Exception:
        return None


def sqm_ookla_accept(identity, accept):
    who = str((identity or {}).get("username") or "")[:64]
    if not accept:
        try:
            os.unlink(SQM_OOKLA_ACCEPT_FILE)
        except FileNotFoundError:
            pass
        print("[sqm] Ookla licence acceptance withdrawn by %s" % who, flush=True)
        return {"ok": True, **sqm_ookla_state()}
    if not who:
        raise ValueError("no user")
    now = time.time()
    rec = {"v": 1, "accepted": True, "by": who, "ts": int(now),
           "at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now)),
           "tuxwall_version": TUXWALL_VERSION, "speedtest_version": _sqm_ookla_cli_version(),
           "eula": SQM_OOKLA_EULA_URL, "privacy": SQM_OOKLA_PRIVACY_URL}
    if not _sqm_write_json(SQM_OOKLA_ACCEPT_FILE, json.dumps(rec, separators=(",", ":")), "sqm"):
        raise OSError("could not record the acceptance")
    print("[sqm] Ookla licence + privacy terms accepted by %s" % who, flush=True)
    return {"ok": True, **sqm_ookla_state(), "accepted_by": who}


def load_sqm_conf():
    conf = dict(SQM_DEFAULTS)
    try:
        with open(SQM_CONF, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                k, v = k.strip().lower(), v.strip().strip('"')
                if k in ("wan", "ifb"):
                    if re.match(r"^[a-zA-Z0-9_.-]{1,16}$", v):
                        conf[k] = v
                elif k in ("up_mbit", "down_mbit", "up_rate", "down_rate"):
                    m = re.match(r"^(\d+)", v)
                    if m:
                        key = "up_mbit" if k.startswith("up") else "down_mbit"
                        conf[key] = max(1, min(10000, int(m.group(1))))
                elif k == "link":
                    if v in SQM_LINK_TYPES:
                        conf["link"] = v
                elif k in ("overhead", "mpu"):
                    lo = -64 if k == "overhead" else 0
                    if re.match(r"^-?\d{1,3}$", v) and lo <= int(v) <= 256:
                        conf[k] = int(v)
    except OSError:
        pass
    return conf


def save_sqm_conf(conf):
    os.makedirs(os.path.dirname(SQM_CONF), exist_ok=True)
    tmp = SQM_CONF + ".tmp"
    with open(tmp, "w") as f:
        f.write("# TuxWall SQM rates (Mbit). Managed by dashboard Bandwidth > Traffic Shaping.\n")
        f.write("WAN=%s\n" % (conf.get("wan") or ""))    # the pin as loaded (or given), never a detected WAN
        f.write("UP_RATE=%dmbit\n" % int(conf["up_mbit"]))
        f.write("DOWN_RATE=%dmbit\n" % int(conf["down_mbit"]))
        # the line's framing: written only when set (a file without it stays as it was)
        if conf.get("link") in SQM_LINK_TYPES:
            f.write("LINK=%s\n" % conf["link"])
            if conf["link"] == "custom":
                for k in ("overhead", "mpu"):
                    if isinstance(conf.get(k), int) and not isinstance(conf.get(k), bool):
                        f.write("%s=%d\n" % (k.upper(), conf[k]))
    os.replace(tmp, SQM_CONF)
    os.chmod(SQM_CONF, 0o644)


def sqm_wan(conf=None):
    """The interface SQM shapes, in tuxwall-sqm.sh's order (3.6.0): WAN= in sqm.conf when not
    empty, else the WAN (_detect_wan_iface = wan.primary_wan: the interfaces.json role, else the
    default route's device; it also takes the unsupported network.json wan_iface first, which
    the script does not). "" when none - never guessed. Read-only: save_sqm_conf keeps writing
    the pin as loaded, never this."""
    conf = load_sqm_conf() if conf is None else conf
    if conf.get("wan"):
        return conf["wan"]
    try:
        wan = (_detect_wan_iface() or "") if _detect_wan_iface is not None else ""
    except Exception:
        return ""
    return wan if re.match(r"^[a-zA-Z0-9_.-]{1,16}$", wan) else ""


def _tc_qdisc_show():
    try:
        proc = subprocess.run(["tc", "-s", "qdisc", "show"],
                              capture_output=True, text=True, timeout=10)
        return proc.stdout if proc.returncode == 0 else ""
    except Exception:
        return ""


def sqm_status():
    conf = load_sqm_conf()
    tc = _tc_qdisc_show()
    # an empty WAN= (no pin) is the WAN, as for the script - was: no device, "inactive" (3.6.0)
    wan = sqm_wan(conf)
    ifb = conf.get("ifb", SQM_DEFAULTS["ifb"])
    # Active if a cake root qdisc is present on WAN and IFB.
    wan_cake = bool(wan) and bool(re.search(r"qdisc cake \S+: dev %s root" % re.escape(wan), tc))
    ifb_cake = bool(re.search(r"qdisc cake \S+: dev %s root" % re.escape(ifb), tc))
    drops = {"up_drops": None, "down_drops": None, "down_overlimits": None}
    m = re.search(r"qdisc cake \S+: dev %s root.*?Sent \S+ bytes \S+ pkt \(dropped (\d+)"
                  % re.escape(wan), tc, re.S)
    if m and wan:
        drops["up_drops"] = int(m.group(1))
    m = re.search(r"qdisc cake \S+: dev %s root.*?Sent \S+ bytes \S+ pkt \(dropped (\d+), overlimits (\d+)"
                  % re.escape(ifb), tc, re.S)
    if m:
        drops["down_drops"] = int(m.group(1))
        drops["down_overlimits"] = int(m.group(2))
    return {"ok": True, "wan": wan, "ifb": ifb, "wan_pinned": bool(conf["wan"]),
            "up_mbit": conf["up_mbit"], "down_mbit": conf["down_mbit"],
            "active": bool(wan_cake and ifb_cake),
            "wan_shaped": wan_cake, "ifb_shaped": ifb_cake,
            "speedtest_available": sqm_speedtest_available(),
            "speedtest_hint": "" if sqm_speedtest_available() else SQM_SPEEDTEST_HINT,
            "engines": sqm_engines(), "engine_default": "cloudflare", "ookla": sqm_ookla_state(),
            **drops}


def sqm_apply(up_mbit, down_mbit, wan=None):
    try:
        up = int(up_mbit)
        down = int(down_mbit)
    except (TypeError, ValueError):
        raise ValueError("Rates must be numbers (Mbit)")
    if not 1 <= up <= 10000:
        raise ValueError("Upload rate must be between 1 and 10000 Mbit")
    if not 1 <= down <= 10000:
        raise ValueError("Download rate must be between 1 and 10000 Mbit")
    conf = load_sqm_conf()
    if wan:
        if not re.match(r"^[a-zA-Z0-9_.-]{1,16}$", wan):
            raise ValueError("Invalid WAN interface")
        conf["wan"] = wan
    conf["up_mbit"] = up
    conf["down_mbit"] = down
    save_sqm_conf(conf)
    if not os.path.isfile(SQM_SCRIPT):
        raise FileNotFoundError("SQM script missing (%s)" % SQM_SCRIPT)
    proc = subprocess.run(["bash", SQM_SCRIPT], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "SQM script failed").strip()[-500:])
    return {"ok": True, **sqm_status(), "applied_output": (proc.stdout or "").strip()[-500:]}


def sqm_maxed_note(d, streams):
    return ("Your line%s may be faster than this test can measure (all %d connections busy). "
            "Compare with Ookla or a wired PC." % ("" if d == "down" else "'s upload", int(streams or 0)))


def _sqm_median(xs):
    xs = sorted(xs)
    n = len(xs)
    return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2.0


def _sqm_runs_agree(vals):
    """Do the speeds a suggestion's median comes from agree - the median run
    and another within SQM_SUGGEST_AGREE of each other? (One run: no.)"""
    s = sorted(v for v in vals if v)

    def close(a, b):
        return abs(a - b) <= SQM_SUGGEST_AGREE * max(a, b)
    if len(s) < 2:
        return False
    k = len(s) // 2
    if len(s) % 2 == 0:
        return close(s[k - 1], s[k])
    return close(s[k - 1], s[k]) or close(s[k], s[k + 1])


def _sqm_run_maxed(t, d):
    return bool(t.get("maxed")) and d in (t.get("maxed_dirs") or SQM_DIRS)


def sqm_cut_check(runs, d, proposed, cur, engine=None):
    """A proposed limit in direction d from these line-speed runs (one engine,
    the newest last): None = fine to suggest; otherwise why not:
    "ceiling" = a built-in run would lower a download limit above
    SQM_CF_CEILING (Cloudflare's service tops out around there - only Ookla
    may); "unconfirmed" / "maxed" = it would lower the limit by more than
    SQM_SUGGEST_CUT although the newest run doesn't measure that low, on the
    word of fewer than 2 agreeing runs, or of a run that could not fill the
    line."""
    if not cur or not proposed:
        return None
    if engine == "cloudflare" and d == "down" and cur > SQM_CF_CEILING and proposed < cur:
        return "ceiling"
    if proposed >= cur * (1 - SQM_SUGGEST_CUT):
        return None
    if runs and (runs[-1].get(d) or 0) >= cur * (1 - SQM_SUGGEST_CUT):
        return "unconfirmed"
    if any(_sqm_run_maxed(t, d) for t in runs):
        return "maxed"
    if not _sqm_runs_agree([t.get(d) for t in runs]):
        return "unconfirmed"
    return None


def _sqm_mbps(x):
    return "{:,}".format(int(round(x)))


def sqm_hold_note(d, why, vals, cur):
    """Why a lower limit is not suggested (one short line); vals = the speeds
    of the runs looked at (the newest last)."""
    what = "download" if d == "down" else "upload"
    vals = [v for v in vals if v]
    if why == "ceiling":
        return ("Download limit kept: the built-in test tops out around 1 Gbit/s — use Ookla to measure a faster line.")
    if why == "maxed":
        return ("%s limit kept: the test may not have filled the line (%s Mbps measured)."
                % (what.capitalize(), _sqm_mbps(vals[-1])))
    if len(vals) < 2:
        return ("This test measured far less than your %s limit (%s vs %s Mbps) — run it again before lowering."
                % (what, _sqm_mbps(vals[-1]), _sqm_mbps(cur)))
    return ("Last %s tests disagree (%s–%s Mbps) — run again before lowering."
            % (what, _sqm_mbps(min(vals)), _sqm_mbps(max(vals))))


def _sqm_engine(t):
    e = t.get("engine", "ookla")
    return e if e in SQM_ENGINES else "ookla"


def sqm_line_runs(tests, now=None):
    """Line-speed runs (shaping off) of the last SQM_SUGGEST_DAYS days, oldest
    first. Built-in runs without "streams" came from the 3.5.0 engine (at most
    ~8 connections: far too low on fast lines) and don't count."""
    now = time.time() if now is None else now
    return [t for t in tests or [] if t.get("down") and t.get("up") and not t.get("shaped")
            and isinstance(t.get("t"), (int, float)) and t["t"] >= now - SQM_SUGGEST_DAYS * 86400
            and not (_sqm_engine(t) == "cloudflare" and not isinstance(t.get("streams"), dict))]


def sqm_engine_runs(runs, engine=None):
    """(engine, runs of that engine): the given engine or the newest run's -
    a median never mixes the built-in test with Ookla."""
    if not engine:
        if not runs:
            return None, []
        engine = _sqm_engine(runs[-1])
    return engine, [t for t in runs if _sqm_engine(t) == engine]


def sqm_suggest(measured_down, measured_up, cfg_down=None, cfg_up=None, history=None, maxed_dirs=(), now=None,
                engine="ookla"):
    """Suggested shaping rates (~93% of measured) + mismatch warnings for the
    run just finished. A big cut needs the earlier line-speed runs of the same
    engine in `history` to agree (sqm_cut_check); a raise is suggested from
    one run. Why a cut is held is said once, by the suggestion
    (sqm_limit_suggestion notes), not here."""
    now = time.time() if now is None else now
    engine = engine if engine in SQM_ENGINES else "ookla"
    out = {}
    for label, meas in (("down", measured_down), ("up", measured_up)):
        if meas and meas > 0:
            out[label + "_suggested"] = max(1, int(meas * SQM_SUGGEST_FACTOR))
        else:
            out[label + "_suggested"] = None
    warnings = []
    held = {}
    earlier = sqm_engine_runs(sqm_line_runs(history, now), engine)[1]
    try:
        for d, meas, cfg in (("down", measured_down, cfg_down), ("up", measured_up, cfg_up)):
            if not (meas and cfg):
                continue
            what = "download" if d == "down" else "upload"
            this = {"t": now, d: meas, "maxed": d in (maxed_dirs or ()), "maxed_dirs": list(maxed_dirs or ()), "engine": engine}
            runs = [t for t in earlier if t.get(d)][-(SQM_SUGGEST_RUNS - 1):] + [this]
            proposed = max(1, int(_sqm_median([t[d] for t in runs]) * SQM_SUGGEST_FACTOR))
            why = sqm_cut_check(runs, d, proposed, cfg, engine)
            if why:
                held[d] = why
                out[d + "_suggested"] = None
            elif proposed < cfg * (1 - SQM_SUGGEST_CUT):
                out[d + "_suggested"] = proposed
                warnings.append(
                    "Measured %s (%d Mbps) is far below your current limit (%d Mbps), and the last %d tests agree. "
                    "Suggested limit: ~%d Mbps." % (what, int(meas), int(cfg), len(runs), proposed))
            elif meas > cfg * 1.05 and (out[d + "_suggested"] or 0) > cfg:   # never "raise" to less than the cap
                warnings.append(
                    "Measured download (%d Mbps) exceeds the configured cap (%d Mbps) — "
                    "shaping is throttling you. Raise the cap to ~%d Mbps." % (int(meas), int(cfg), out["down_suggested"] or 0)
                    if d == "down" else
                    "Measured upload (%d Mbps) exceeds the configured cap (%d Mbps) — "
                    "raise it to ~%d Mbps." % (int(meas), int(cfg), out["up_suggested"] or 0))
    except (TypeError, ValueError):
        pass
    out["warnings"] = warnings
    out["held"] = held
    return out


_sqm_test_job = {"running": False, "stage": "", "result": None, "error": None, "shaped": False, "engine": "cloudflare"}
_sqm_test_lock = threading.Lock()
SQM_ENGINES = ("cloudflare", "ookla")


def sqm_engines():
    """Speed test engines on this router: the built-in one always, Ookla's
    CLI only when the administrator installed it (TuxWall doesn't ship it)."""
    return ["cloudflare"] + (["ookla"] if sqm_speedtest_available() else [])


def sqm_test_options(body, raw=b""):
    """POST /api/sqm/speedtest/start body: {} = line speed (shaping lifted)
    with the built-in engine; optional "shaped": true (bufferbloat with
    shaping on) and "engine": "cloudflare" | "ookla". Anything else -> ValueError."""
    if raw and raw.strip() and not (isinstance(body, dict) and body):
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ValueError("Body must be a JSON object")
        if not isinstance(doc, dict):
            raise ValueError("Body must be a JSON object")
    body = body if isinstance(body, dict) else {}
    extra = sorted(str(k) for k in set(body) - {"shaped", "engine"})
    if extra:
        raise ValueError("Unknown field: %s" % ", ".join(k[:20] for k in extra[:3]))
    shaped = body.get("shaped", False)
    if not isinstance(shaped, bool):
        raise ValueError("shaped must be true or false")
    engine = body.get("engine", "cloudflare")
    if not isinstance(engine, str) or engine not in SQM_ENGINES:
        raise ValueError("engine must be \"cloudflare\" or \"ookla\"")
    return {"shaped": shaped, "engine": engine}


def _sqm_stage(text):
    with _sqm_test_lock:
        _sqm_test_job["stage"] = text


def _sqm_test_worker(shaped=False, engine="cloudflare"):
    pinger = probe = None
    lifted = False
    t_start = time.time()
    try:
        if engine == "ookla" and not sqm_speedtest_available():
            raise RuntimeError(SQM_SPEEDTEST_HINT)
        if engine == "ookla" and sqm_ookla_acceptance() is None:
            raise RuntimeError(SQM_OOKLA_NOT_ACCEPTED)
        conf = load_sqm_conf()
        wan, ifb = sqm_wan(conf), conf.get("ifb", SQM_DEFAULTS["ifb"])
        # Bufferbloat: ping the latency monitor's target ~4/s from here to the
        # end of the speed test - SQM_BLOAT_IDLE s idle first (shaping still
        # on, nothing loaded), then through the download and upload phases.
        colo = ""
        if engine == "cloudflare":
            _sqm_stage("Contacting Cloudflare's speed test")
            _, colo = sqm_cf_preflight()        # unreachable -> a clean error before shaping is touched
        _sqm_stage("Measuring idle latency (%d s)" % SQM_BLOAT_IDLE)
        pinger = SqmPinger(_latency_monitor().target if _latency_monitor() is not None else LATENCY_TARGET, wan).start()
        if engine == "cloudflare":
            probe = SqmHttpProbe().start()
        idle0 = time.time()
        time.sleep(SQM_BLOAT_IDLE)
        idle1 = time.time()
        if not shaped:
            _sqm_stage("Removing shaping for clean measurement")
            lifted = True
            # Best-effort removal; ignore failures (already unshaped).
            for kind in (("root", "ingress") if wan else ()):     # no WAN found: nothing shaped there
                subprocess.run(["tc", "qdisc", "del", "dev", wan, kind],
                               capture_output=True, timeout=15)
            subprocess.run(["tc", "qdisc", "del", "dev", ifb, "root"],
                           capture_output=True, timeout=15)
        # shaped: CAKE stays exactly as it is (no tc calls, no restore) - the
        # test measures what the LAN sees through the shapers.
        warnings, http_samples = [], []
        st0 = time.time()
        if engine == "ookla":
            _sqm_stage("Running speedtest with shaping on (~30-60 s)" if shaped else "Running speedtest (this takes ~30-60s)")
            # Ookla speedtest aborts with std::logic_error (basic_string null)
            # when HOME is unset, as under systemd — always provide one.
            _st_env = dict(os.environ)
            _st_env.setdefault("HOME", "/root")
            rc, data, marks, text = sqm_run_speedtest(_st_env, timeout=180)
            if rc != 0:
                raise RuntimeError((text or "speedtest failed").strip()[-300:])
        else:
            data, marks, warnings = sqm_run_cloudflare(colo, on_stage=_sqm_stage, deadline=t_start + SQM_CF_TIMEOUT)
        st1 = time.time()
        samples, rates = pinger.stop()
        if probe is not None:
            http_samples = probe.stop()
        data = data if isinstance(data, dict) else {}
        # Ookla CLI schema: top-level "download"/"upload" objects, each with
        # "bandwidth" in bytes/sec; "ping" has latency/jitter in ms.
        dl = (data.get("download") or {}).get("bandwidth")
        ul = (data.get("upload") or {}).get("bandwidth")
        down_mbps = round(dl * 8 / 1e6, 1) if dl else None
        up_mbps = round(ul * 8 / 1e6, 1) if ul else None
        ping = data.get("ping") or {}
        maxed_dirs = [d for d, k in (("down", "download"), ("up", "upload"))
                      if engine == "cloudflare" and (data.get(k) or {}).get("maxed") is True]
        result = {
            "down_mbps": down_mbps, "up_mbps": up_mbps,
            "idle_ms": ping.get("latency"), "jitter_ms": ping.get("jitter"),
            "packet_loss": data.get("packetLoss"),
            "server": (data.get("server") or {}).get("name"),
            "isp": (data.get("isp") or {}),
            "result_url": (data.get("result") or {}).get("url"),
            # shaped runs measure the limits themselves: no limit advice from them
            "suggestion": None if shaped else sqm_suggest(down_mbps, up_mbps, conf["down_mbit"], conf["up_mbit"],
                                                          history=get_sqm_tests().list(), maxed_dirs=maxed_dirs,
                                                          engine=engine),
            "measured_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "shaped": shaped, "engine": engine, "warnings": warnings,
        }
        if engine == "cloudflare":
            result["streams"] = {d: (data.get(k) or {}).get("streams") for d, k in (("down", "download"), ("up", "upload"))}
            result["per_stream_mbps"] = {d: round((data.get(k) or {})["per_stream"] * 8 / 1e6, 1) if (data.get(k) or {}).get("per_stream") else None
                                         for d, k in (("down", "download"), ("up", "upload"))}
            result["maxed"] = bool(maxed_dirs)
            result["maxed_dirs"] = maxed_dirs
        try:
            bloat = sqm_bufferbloat(samples, (idle0, idle1), marks, rates, (st0, st1),
                                    data if engine == "ookla" else None, shaped=shaped)
            if bloat["idle"]["median"] is None and http_samples:
                # ICMP got no replies: the HTTP round trips to Cloudflare instead
                bloat = sqm_bufferbloat(http_samples, (idle0, idle1), marks, rates, (st0, st1), None, shaped=shaped)
                bloat["source"] = "http"
            if engine == "cloudflare" and bloat["idle"]["median"] is not None:
                result["idle_ms"] = bloat["idle"]["median"]
            result["bufferbloat"] = bloat
            if down_mbps and up_mbps:
                if get_sqm_tests().add(sqm_test_record(time.time(), down_mbps, up_mbps, bloat, conf, data, shaped=shaped,
                                                       engine=engine)):
                    # stored: the latest-test block shows the "may be faster" note - not twice
                    maxed_notes = {sqm_maxed_note(d, (result.get("streams") or {}).get(d)) for d in maxed_dirs}
                    result["warnings"] = [w for w in warnings if w not in maxed_notes]
        except Exception as exc:     # the grade is extra: never fail the speed test for it
            print("[sqm-tests] bufferbloat summary failed: %r" % (exc,), flush=True)
        with _sqm_test_lock:
            _sqm_test_job["stage"] = "Restoring shaping" if lifted else "Done"
            _sqm_test_job["result"] = result
        if lifted:
            lifted = False
            proc = subprocess.run(["bash", SQM_SCRIPT], capture_output=True, text=True, timeout=60)
            if proc.returncode != 0:
                with _sqm_test_lock:
                    _sqm_test_job["error"] = "Speedtest OK, but shaping restore FAILED: %s. Re-run: sudo %s" % (
                        (proc.stderr or proc.stdout or "").strip()[-200:], SQM_SCRIPT)
    except Exception as exc:
        if lifted:
            try:
                subprocess.run(["bash", SQM_SCRIPT], capture_output=True, timeout=60)
            except Exception:
                pass
        msg = str(exc) if isinstance(exc, (SqmCfError, RuntimeError, ValueError, OSError)) else _sqm_cf_reason(exc)
        with _sqm_test_lock:
            _sqm_test_job["error"] = msg[:400]
    finally:
        if pinger is not None:
            pinger.stop()
        if probe is not None:
            probe.stop()
        with _sqm_test_lock:
            _sqm_test_job["running"] = False
            if not _sqm_test_job["error"]:
                _sqm_test_job["stage"] = "Done"


class SqmTestRefused(ValueError):
    """A test that cannot start in the current state (409)."""


def sqm_speedtest_start(shaped=False, engine="cloudflare"):
    if engine not in SQM_ENGINES:
        raise ValueError("unknown speed test engine")
    with _sqm_test_lock:
        if _sqm_test_job["running"]:
            raise SqmTestRefused("A speedtest is already running")
    if engine == "ookla" and not sqm_speedtest_available():
        raise SqmTestRefused("Ookla's speedtest is not installed here - use the built-in test (or install it: %s)"
                             % SQM_SPEEDTEST_INSTALL)
    if engine == "ookla" and sqm_ookla_acceptance() is None:
        raise SqmTestRefused(SQM_OOKLA_NOT_ACCEPTED)
    if shaped and not sqm_status().get("active"):
        raise SqmTestRefused("Shaping is off - apply limits first, or run the line-speed test")
    with _sqm_test_lock:
        if _sqm_test_job["running"]:
            raise SqmTestRefused("A speedtest is already running")
        _sqm_test_job.update({"running": True, "stage": "Starting", "result": None, "error": None, "shaped": shaped,
                              "engine": engine})
    threading.Thread(target=_sqm_test_worker, args=(shaped, engine), daemon=True).start()
    return {"ok": True, "running": True, "shaped": shaped, "engine": engine}


def sqm_speedtest_status():
    with _sqm_test_lock:
        return {"ok": True, "running": _sqm_test_job["running"],
                "stage": _sqm_test_job["stage"],
                "result": _sqm_test_job["result"],
                "error": _sqm_test_job["error"],
                "shaped": _sqm_test_job["shaped"], "engine": _sqm_test_job["engine"]}


# --- SQM statistics + bufferbloat tests (Bandwidth > Traffic Shaping, 3.5.0) ---
# Every SQM_STATS_STEP s the CAKE counters of the WAN egress qdisc (upload) and
# the IFB ingress qdisc (download) are read (`tc -s -j qdisc show dev X`; the
# text output is parsed when this iproute2 has no CAKE JSON) and turned into
# per-interval deltas: bytes + packets per tin, drops, ECN marks and ACK-filter
# drops, with the current average / peak queue delay per tin, the backlog and
# the flow count. Each row also carries the WAN throughput (/proc/net/dev, the
# bandwidth monitor's reader) and the latency monitor's newest sample. 1 h of
# 10 s rows in memory; 24 h of 1 min rows persisted (SQM_STATS_FILE, root 0600,
# atomic, every 2 min and before a reload; a corrupt / foreign / oversized
# file is ignored). Shaping off (no CAKE root qdisc on either side): nothing
# is collected and nothing is logged. A qdisc re-created (Apply, a speed test,
# a reboot: new handle, a counter lower, another tin count) starts a new
# baseline - never a delta.
#
# Row (API and memory): [t, dur, rx_bps, tx_bps, lat_ms, lat_max_ms, jitter_ms,
# loss_pct, DOWN, UP]; DOWN / UP = None (no CAKE / baseline) or [bytes per tin,
# packets per tin (None in the 1 min store), drops, marks, ack_drops, avg delay
# us per tin, peak delay us per tin, backlog bytes, flows].
SQM_STATS_FILE = "/var/lib/tuxwall/sqm-stats.json"
SQM_STATS_STEP = 10
SQM_STATS_LIVE_N = 360             # 1 h of 10 s rows (memory only)
SQM_STATS_MIN_N = 1440             # 24 h of 1 min rows (persisted)
SQM_STATS_SAVE_EVERY = 120
SQM_STATS_FILE_MAX = 300 * 1024    # never write more than this (oldest minutes go first) ...
SQM_STATS_READ_MAX = 1 << 20       # ... or read more than this
SQM_STATS_RANGES = {"live": (600, 10), "1h": (3600, 10), "24h": (86400, 300)}
SQM_LAT_FRESH = 25                 # a latency sample joins rows up to this old (the monitor pings every ~14 s)
SQM_DIRS = ("down", "up")
SQM_TIN_NAMES = {
    "besteffort": ["Best Effort"],
    "diffserv3": ["Bulk", "Best Effort", "Voice"],
    "diffserv4": ["Bulk", "Best Effort", "Video", "Voice"],
}
SQM_TIN_MAX = 8
_SQM_RATE_UNITS = {"bit": 1, "kbit": 10 ** 3, "mbit": 10 ** 6, "gbit": 10 ** 9, "tbit": 10 ** 12}
_SQM_TIME_UNITS = {"us": 1, "ms": 10 ** 3, "s": 10 ** 6}
_SQM_SIZE_UNITS = {"b": 1, "kb": 1024, "mb": 1024 ** 2, "gb": 1024 ** 3}
_SQM_TABLE_KEYS = ("thresh", "target", "interval", "pk_delay", "av_delay", "sp_delay", "backlog", "pkts",
                   "bytes", "way_inds", "way_miss", "way_cols", "drops", "marks", "ack_drop", "sp_flows",
                   "bk_flows", "un_flows", "max_len", "quantum")
_SQM_FLOWMODES = ("flowblind", "srchost", "dsthost", "hosts", "flows", "dual-srchost", "dual-dsthost",
                  "triple-isolate")
_SQM_DIFFSERV = ("besteffort", "precedence", "diffserv3", "diffserv4", "diffserv8")


def _sqm_uint(x):
    if isinstance(x, bool):
        return 0
    try:
        return max(0, int(x))
    except (TypeError, ValueError):
        return 0


def _sqm_unit(tok, units):
    """"16937Kbit" / "2.25ms" / "12Kb" -> base units (int); 0 when unreadable."""
    m = re.match(r"^(\d+(?:\.\d+)?)([A-Za-z]*)$", str(tok or ""))
    if not m:
        return 0
    u = m.group(2).lower()
    if u not in units:
        return 0
    return int(round(float(m.group(1)) * units[u]))


def _sqm_tin_names(diffserv, n, given=None):
    names = [str(x)[:24] for x in (given or [])] or list(SQM_TIN_NAMES.get(diffserv or "", []))
    if len(names) != n:
        names = ["Tin %d" % i for i in range(n)]
    return names


def _sqm_options():
    return {"bandwidth": None, "diffserv": "", "flowmode": "", "nat": False, "wash": False, "ingress": False,
            "ack_filter": "disabled", "split_gso": False, "rtt_us": None, "atm": "", "raw": False,
            "overhead": None, "mpu": None}


def sqm_cake_from_json(q):
    """One qdisc object of `tc -s -j qdisc show` -> the normalised CAKE
    snapshot (None if it is not CAKE). "tins" is None when this iproute2
    prints no per-tin JSON (the caller then parses the text output)."""
    if not isinstance(q, dict) or q.get("kind") != "cake":
        return None
    o = q.get("options") if isinstance(q.get("options"), dict) else {}
    opts = _sqm_options()
    bw = _sqm_uint(o.get("bandwidth")) * 8          # JSON: bytes per second; 0 = unlimited
    opts.update({
        "bandwidth": bw or None, "diffserv": str(o.get("diffserv") or "")[:16],
        "flowmode": str(o.get("flowmode") or "")[:16], "nat": bool(o.get("nat")), "wash": bool(o.get("wash")),
        "ingress": bool(o.get("ingress")), "ack_filter": str(o.get("ack-filter") or "disabled")[:16],
        "split_gso": bool(o.get("split_gso")), "rtt_us": _sqm_uint(o.get("rtt")) or None,
        "atm": str(o.get("atm") or "")[:8], "raw": bool(o.get("raw")),
        "overhead": o.get("overhead") if isinstance(o.get("overhead"), int) and not isinstance(o.get("overhead"), bool) else None,
        "mpu": _sqm_uint(o.get("mpu")) if o.get("mpu") is not None else None,
    })
    tins = None
    if isinstance(q.get("tins"), list):
        raw = [t for t in q["tins"] if isinstance(t, dict)][:SQM_TIN_MAX]
        names = _sqm_tin_names(opts["diffserv"], len(raw))
        tins = [{
            "name": names[i], "bytes": _sqm_uint(t.get("sent_bytes")), "pkts": _sqm_uint(t.get("sent_packets")),
            "drops": _sqm_uint(t.get("drops")), "marks": _sqm_uint(t.get("ecn_mark")),
            "ack": _sqm_uint(t.get("ack_drops")), "av_us": _sqm_uint(t.get("avg_delay_us")),
            "pk_us": _sqm_uint(t.get("peak_delay_us")), "sp_us": _sqm_uint(t.get("base_delay_us")),
            "backlog": _sqm_uint(t.get("backlog_bytes")),
            "flows": _sqm_uint(t.get("sparse_flows")) + _sqm_uint(t.get("bulk_flows")) + _sqm_uint(t.get("unresponsive_flows")),
            "thresh": _sqm_uint(t.get("threshold_rate")) * 8,
        } for i, t in enumerate(raw)]
    return {"handle": str(q.get("handle") or ""), "options": opts, "bytes": _sqm_uint(q.get("bytes")),
            "packets": _sqm_uint(q.get("packets")), "drops": _sqm_uint(q.get("drops")),
            "overlimits": _sqm_uint(q.get("overlimits")), "backlog": _sqm_uint(q.get("backlog")), "tins": tins}


def sqm_cake_from_text(text):
    """`tc -s qdisc show dev X` -> the same shape as sqm_cake_from_json (the
    first CAKE root qdisc), None without one."""
    lines = str(text or "").splitlines()
    start = next((i for i, ln in enumerate(lines) if re.match(r"^qdisc cake \S+ ", ln) and " root " in ln + " "), None)
    if start is None:
        return None
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("qdisc ")), len(lines))
    block = lines[start:end]
    toks = block[0].split()
    opts = _sqm_options()
    flags = {"nat": ("nat", True), "nonat": ("nat", False), "wash": ("wash", True), "nowash": ("wash", False),
             "ingress": ("ingress", True), "ack-filter": ("ack_filter", "enabled"),
             "ack-filter-aggressive": ("ack_filter", "aggressive"), "no-ack-filter": ("ack_filter", "disabled"),
             "split-gso": ("split_gso", True), "no-split-gso": ("split_gso", False), "raw": ("raw", True),
             "noatm": ("atm", "noatm"), "atm": ("atm", "atm"), "ptm": ("atm", "ptm")}
    i = 3
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        if t == "bandwidth":
            opts["bandwidth"] = None if nxt == "unlimited" else (_sqm_unit(nxt, _SQM_RATE_UNITS) or None)
            i += 2
            continue
        if t == "rtt":
            opts["rtt_us"] = _sqm_unit(nxt, _SQM_TIME_UNITS) or None
            i += 2
            continue
        if t in ("overhead", "mpu"):
            try:
                opts[t] = int(nxt)
            except ValueError:
                pass
            i += 2
            continue
        if t in ("refcnt", "parent", "memlimit", "fwmark"):
            i += 2
            continue
        if t in _SQM_DIFFSERV:
            opts["diffserv"] = t
        elif t in _SQM_FLOWMODES:
            opts["flowmode"] = t
        elif t in flags:
            opts[flags[t][0]] = flags[t][1]
        i += 1
    body = "\n".join(block)
    m = re.search(r"Sent (\d+) bytes (\d+) pkt \(dropped (\d+), overlimits (\d+)", body)
    mb = re.search(r"(?m)^\s*backlog (\S+) \d+p", body)
    snap = {"handle": toks[2] if len(toks) > 2 else "", "options": opts,
            "bytes": int(m.group(1)) if m else 0, "packets": int(m.group(2)) if m else 0,
            "drops": int(m.group(3)) if m else 0, "overlimits": int(m.group(4)) if m else 0,
            "backlog": _sqm_unit(mb.group(1), _SQM_SIZE_UNITS) if mb else 0, "tins": []}
    first = next((k for k, ln in enumerate(block) if k > 0 and ln.split()[:1] and ln.split()[0] in ("thresh", "target", "interval")
                  and len(ln.split()) >= 2), None)
    if first is None:
        return snap
    rows = {}
    for ln in block[first:]:
        p = ln.split()
        if not p or p[0] not in _SQM_TABLE_KEYS:
            break
        rows[p[0]] = p[1:]
    n = min(SQM_TIN_MAX, max((len(v) for v in rows.values()), default=0))
    header = [x for x in re.split(r"\s{2,}", block[first - 1].strip()) if x]
    names = _sqm_tin_names(opts["diffserv"], n, header if len(header) == n else None)

    def col(key, k, units=None):
        v = rows.get(key) or []
        if k >= len(v):
            return 0
        return _sqm_unit(v[k], units) if units else _sqm_uint(v[k]) if v[k].isdigit() else 0
    for k in range(n):
        snap["tins"].append({
            "name": names[k], "bytes": col("bytes", k), "pkts": col("pkts", k), "drops": col("drops", k),
            "marks": col("marks", k), "ack": col("ack_drop", k), "av_us": col("av_delay", k, _SQM_TIME_UNITS),
            "pk_us": col("pk_delay", k, _SQM_TIME_UNITS), "sp_us": col("sp_delay", k, _SQM_TIME_UNITS),
            "backlog": col("backlog", k, _SQM_SIZE_UNITS),
            "flows": col("sp_flows", k) + col("bk_flows", k) + col("un_flows", k),
            "thresh": col("thresh", k, _SQM_RATE_UNITS)})
    return snap


def _sqm_tc(args, timeout=5):
    try:
        proc = subprocess.run(["tc"] + list(args), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def sqm_read_cake(dev):
    """The CAKE root qdisc of `dev` (normalised), None when absent / no tc."""
    if not dev or not re.match(r"^[a-zA-Z0-9_.-]{1,16}$", dev):
        return None
    out = _sqm_tc(["-s", "-j", "qdisc", "show", "dev", dev])
    if out is None:
        return None
    try:
        arr = json.loads(out)
    except ValueError:
        arr = None
    if isinstance(arr, list):
        cake = next((q for q in arr if isinstance(q, dict) and q.get("kind") == "cake" and q.get("root")), None)
        if cake is None:
            return None
        snap = sqm_cake_from_json(cake)
        if snap is not None and snap["tins"] is not None:
            return snap
    txt = _sqm_tc(["-s", "qdisc", "show", "dev", dev])
    return sqm_cake_from_text(txt) if txt else None


def _sqm_dir_delta(prev, cur):
    """Interval delta of one direction, None = new baseline (re-created qdisc)."""
    if not prev or not cur or prev["handle"] != cur["handle"] or len(prev["tins"]) != len(cur["tins"]) or not cur["tins"]:
        return None
    b, p = [], []
    drops = marks = ack = 0
    for a, c in zip(prev["tins"], cur["tins"]):
        if any(c[k] < a[k] for k in ("bytes", "pkts", "drops", "marks", "ack")):
            return None
        b.append(c["bytes"] - a["bytes"])
        p.append(c["pkts"] - a["pkts"])
        drops += c["drops"] - a["drops"]
        marks += c["marks"] - a["marks"]
        ack += c["ack"] - a["ack"]
    return [b, p, drops, marks, ack, [t["av_us"] for t in cur["tins"]], [t["pk_us"] for t in cur["tins"]],
            sum(t["backlog"] for t in cur["tins"]), sum(t["flows"] for t in cur["tins"])]


def _sqm_mean(xs, nd=1):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), nd) if xs else None


def sqm_aggregate(rows, t, dur):
    """Rows -> one row starting at t: rates time-weighted, counts summed,
    delays averaged (peak delay, backlog, flows: the maximum)."""
    cover = sum(r[1] for r in rows) or 1
    out = [t, dur, int(round(sum(r[2] * r[1] for r in rows) / cover)), int(round(sum(r[3] * r[1] for r in rows) / cover)),
           _sqm_mean([r[4] for r in rows]), max((r[5] for r in rows if r[5] is not None), default=None),
           _sqm_mean([r[6] for r in rows], 2), _sqm_mean([r[7] for r in rows]), None, None]
    for j in (8, 9):
        ds = [r[j] for r in rows if r[j]]
        if not ds:
            continue
        n = len(ds[-1][0])
        ds = [d for d in ds if len(d[0]) == n]
        pk = [d[1] for d in ds if d[1] is not None]
        out[j] = [[sum(d[0][k] for d in ds) for k in range(n)],
                  [sum(x[k] for x in pk) for k in range(n)] if len(pk) == len(ds) else None,
                  sum(d[2] for d in ds), sum(d[3] for d in ds), sum(d[4] for d in ds),
                  [int(round(sum(d[5][k] for d in ds) / len(ds))) for k in range(n)],
                  [max(d[6][k] for d in ds) for k in range(n)], max(d[7] for d in ds), max(d[8] for d in ds)]
    return out


def _sqm_num(x):
    return x is None or (isinstance(x, (int, float)) and not isinstance(x, bool) and x >= 0)


def _sqm_ints(v, n=None):
    return isinstance(v, list) and len(v) <= SQM_TIN_MAX and (n is None or len(v) == n) and all(_bw_uint(x) for x in v)


class SqmStats:
    def __init__(self, path=None):
        self.path = path or SQM_STATS_FILE
        self.lock = threading.Lock()
        self.live = deque(maxlen=SQM_STATS_LIVE_N)
        self.mins = OrderedDict()      # minute start -> aggregated row
        self.acc = None                # [minute start, [rows]] (the minute being filled)
        self.prev = {}                 # direction -> last CAKE snapshot
        self.wan_prev = None           # (t, rx, tx) byte counters
        self.last_t = None
        self.meta = {"state": "off", "at": 0, "cake": {}, "tins": {}, "wan": "", "ifb": ""}
        self.dirty = False
        self.load()

    def tick(self, now, cakes, wan_counts=None, lat=None, wan="", ifb=""):
        """One collection: cakes = {"down": snapshot|None, "up": snapshot|None},
        wan_counts = (rx_bytes, tx_bytes) of the WAN interface, lat = the
        latency monitor's newest sample. Returns the new row (None: baseline
        or shaping off)."""
        with self.lock:
            on = [d for d in SQM_DIRS if cakes.get(d)]
            self.meta = {"state": "on" if len(on) == 2 else "partial" if on else "off", "at": now, "wan": wan, "ifb": ifb,
                         "cake": {d: cakes[d]["options"] for d in on},
                         "tins": {d: [t["name"] for t in cakes[d]["tins"] or []] for d in on}}
            dirs = {}
            for d in SQM_DIRS:
                dirs[d] = _sqm_dir_delta(self.prev.get(d), cakes.get(d))
                self.prev[d] = cakes.get(d) if cakes.get(d) and cakes[d]["tins"] is not None else None
            rates = None
            if wan_counts and self.wan_prev and now > self.wan_prev[0] and wan_counts[0] >= self.wan_prev[1] \
                    and wan_counts[1] >= self.wan_prev[2]:
                dt = now - self.wan_prev[0]
                rates = ((wan_counts[0] - self.wan_prev[1]) * 8 / dt, (wan_counts[1] - self.wan_prev[2]) * 8 / dt)
            self.wan_prev = (now, wan_counts[0], wan_counts[1]) if wan_counts else None
            if not on:
                self.last_t = None
                return None
            if self.last_t is None or not (0 < now - self.last_t <= 3 * SQM_STATS_STEP):
                self.last_t = now
                return None
            t0, dur = self.last_t, now - self.last_t
            self.last_t = now
            if rates is None:          # no /proc/net/dev counters: what went through the shapers
                rates = tuple(sum(dirs[d][0]) * 8 / dur if dirs[d] else 0 for d in SQM_DIRS)
            fresh = lat if lat and lat.get("ts") and now - lat["ts"] <= SQM_LAT_FRESH else None
            row = [round(t0, 1), round(dur, 1), int(round(rates[0])), int(round(rates[1])),
                   fresh and fresh.get("avg_ms"), fresh and fresh.get("max_ms"),
                   fresh and fresh.get("jitter_ms"), fresh and fresh.get("loss_pct"), dirs["down"], dirs["up"]]
            if fresh and fresh.get("loss_pct") == 100:
                row[4] = row[5] = row[6] = None
            self.live.append(row)
            self._minute_add(row)
            self.dirty = True
            return row

    def _minute_add(self, row):
        k = int(row[0] // 60) * 60
        if self.acc is not None and self.acc[0] != k:
            self.mins[self.acc[0]] = sqm_aggregate(self.acc[1], self.acc[0], 60)
            self.acc = None
        if self.acc is None:
            self.acc = [k, []]
        self.acc[1].append(row)
        self._prune_mins(row[0])

    def _prune_mins(self, now):
        cut = now - 60 * (SQM_STATS_MIN_N + 1)
        for k in [k for k in self.mins if k < cut or k > now + 3600]:
            del self.mins[k]
        if len(self.mins) > SQM_STATS_MIN_N + 1:
            for k in sorted(self.mins)[:len(self.mins) - SQM_STATS_MIN_N - 1]:
                del self.mins[k]

    def _minute_rows(self):
        rows = [self.mins[k] for k in sorted(self.mins)]
        if self.acc is not None and self.acc[1]:
            rows.append(sqm_aggregate(self.acc[1], self.acc[0], 60))
        return rows

    def collect(self, now=None):
        conf = load_sqm_conf()
        wan, ifb = sqm_wan(conf), conf.get("ifb", SQM_DEFAULTS["ifb"])
        cakes = {"up": sqm_read_cake(wan), "down": sqm_read_cake(ifb)}
        counts = BandwidthMonitor._read().get(wan)
        lat = _latency_monitor().latest() if _latency_monitor() is not None else None
        return self.tick(time.time() if now is None else now, cakes,
                         (counts["rx"], counts["tx"]) if counts else None, lat, wan, ifb)

    # -- view --
    def view(self, rng, now=None, conf=None):
        rng = rng if rng in SQM_STATS_RANGES else "live"
        span, step = SQM_STATS_RANGES[rng]
        now = time.time() if now is None else now
        start = now - span
        with self.lock:
            live = [r for r in self.live if r[0] + r[1] > start and r[0] <= now]
            mins = self._minute_rows()
            meta = dict(self.meta)
            since = min([r[0] for r in mins[:1]] + [r[0] for r in list(self.live)[:1]], default=None)
        if rng == "24h":
            buckets = OrderedDict()
            for r in mins:
                if r[0] + 60 <= start or r[0] > now:
                    continue
                buckets.setdefault(int(r[0] // step) * step, []).append(r)
            pts = [sqm_aggregate(rs, k, step) for k, rs in buckets.items()]
        else:
            pts = live
            if rng == "1h":            # after a restart: the persisted minutes until the 10 s rows begin
                first = live[0][0] if live else now
                pts = [r for r in mins if r[0] + 60 > start and r[0] + 60 <= first] + live
        conf = conf or {}
        limits = {}
        for d, key in (("down", "down_mbit"), ("up", "up_mbit")):
            o = (meta.get("cake") or {}).get(d) or {}
            limits[d] = o.get("bandwidth") or (conf.get(key) * 1000000 if conf.get(key) else None)
        return {"ok": True, "range": rng, "span": span, "step": step, "now": now, "state": meta["state"],
                "active": meta["state"] == "on", "collected_at": meta["at"] or None,
                "wan": meta.get("wan") or conf.get("wan", ""), "ifb": meta.get("ifb") or conf.get("ifb", ""),
                "limits": limits, "cake": meta.get("cake") or {}, "tins": meta.get("tins") or {},
                "since": since, "points": pts}

    # -- persistence --
    def _doc(self, now):
        with self.lock:
            rows = self._minute_rows()
            tins = dict(self.meta.get("tins") or {})
        base = int(now // 60) * 60 - 60 * SQM_STATS_MIN_N
        out = []
        for r in rows:
            if r[0] < base:
                continue
            row = [int((r[0] - base) // 60), int(round(r[2] / 1000)), int(round(r[3] / 1000)), r[4], r[5], r[6], r[7]]
            for d in (r[8], r[9]):
                row.append(None if not d else [[_bw_kib(x) for x in d[0]], d[2], d[3], d[4], d[5], d[6],
                                               _bw_kib(d[7]), d[8]])
            out.append(row)
        return {"v": 1, "step": 60, "saved": int(now), "base": base, "tins": tins, "rows": out}

    def load(self):
        try:
            with open(self.path, "rb") as f:
                raw = f.read(SQM_STATS_READ_MAX + 1)
            if len(raw) > SQM_STATS_READ_MAX:
                raise ValueError("larger than %d bytes" % SQM_STATS_READ_MAX)
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict) or doc.get("v") != 1 or doc.get("step") != 60:
                raise ValueError("unknown format")
            base, rows_in, tins = doc.get("base"), doc.get("rows"), doc.get("tins")
            if not (_bw_uint(base) and base % 60 == 0 and isinstance(rows_in, list) and isinstance(tins, dict)):
                raise ValueError("bad header")
            for d, names in tins.items():
                if d not in SQM_DIRS or not (isinstance(names, list) and len(names) <= SQM_TIN_MAX
                                             and all(isinstance(x, str) and len(x) <= 24 for x in names)):
                    raise ValueError("bad tin names")
            now = time.time()
            mins = OrderedDict()
            for row in rows_in:
                if not (isinstance(row, list) and len(row) == 9 and _bw_uint(row[0]) and _bw_uint(row[1])
                        and _bw_uint(row[2]) and all(_sqm_num(x) for x in row[3:7])):
                    raise ValueError("bad row")
                dirs = []
                for d in row[7:9]:
                    if d is None:
                        dirs.append(None)
                        continue
                    if not (isinstance(d, list) and len(d) == 8 and _sqm_ints(d[0]) and _sqm_ints(d[4], len(d[0]))
                            and _sqm_ints(d[5], len(d[0])) and all(_bw_uint(x) for x in (d[1], d[2], d[3], d[6], d[7]))):
                        raise ValueError("bad direction")
                    dirs.append([[x * 1024 for x in d[0]], None, d[1], d[2], d[3], d[4], d[5], d[6] * 1024, d[7]])
                t = base + row[0] * 60
                if not (now - 60 * (SQM_STATS_MIN_N + 1) <= t <= now + 60):
                    continue
                mins[t] = [t, 60, row[1] * 1000, row[2] * 1000, row[3], row[4], row[5], row[6], dirs[0], dirs[1]]
            with self.lock:
                self.mins = OrderedDict(sorted(mins.items()))
                if tins and not self.meta["tins"]:
                    self.meta["tins"] = tins
            return True
        except FileNotFoundError:
            return False
        except (OSError, ValueError, TypeError, AttributeError, UnicodeDecodeError) as exc:
            print("[sqm-stats] ignoring %s: %s" % (self.path, exc), flush=True)
            return False

    def save(self, now=None):
        now = time.time() if now is None else now
        doc = self._doc(now)
        with self.lock:
            self.dirty = False
        data = json.dumps(doc, separators=(",", ":"))
        while len(data) > SQM_STATS_FILE_MAX and doc["rows"]:
            doc["rows"] = doc["rows"][max(1, len(doc["rows"]) // 20):]     # the oldest minutes go first
            data = json.dumps(doc, separators=(",", ":"))
        return _sqm_write_json(self.path, data, "sqm-stats", self)


def _sqm_write_json(path, data, tag, owner=None):
    """Atomic 0600 write (temp file in the same directory, then rename)."""
    d = os.path.dirname(path) or "."
    try:
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", dir=d)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(data)
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return True
    except OSError as exc:
        print("[%s] save failed: %s" % (tag, exc), flush=True)
        if owner is not None:
            with owner.lock:
                owner.dirty = True
        return False


_SQM_STATS = None
_SQM_STATS_LOCK = threading.Lock()


def get_sqm_stats():
    global _SQM_STATS
    with _SQM_STATS_LOCK:
        if _SQM_STATS is None:
            _SQM_STATS = SqmStats()
        return _SQM_STATS


def _sqm_stats_loop():
    st = get_sqm_stats()
    last_save = time.time()
    last_err = 0.0
    while True:
        t0 = time.time()
        try:
            st.collect()
        except Exception as exc:
            if t0 - last_err > 3600:      # at most one line an hour
                last_err = t0
                print("[sqm-stats] collect failed: %r" % (exc,), flush=True)
        try:
            if st.dirty and time.time() - last_save >= SQM_STATS_SAVE_EVERY - 1:
                st.save()
                last_save = time.time()
        except Exception as exc:
            print("[sqm-stats] save failed: %r" % (exc,), flush=True)
        time.sleep(max(1.0, SQM_STATS_STEP - (time.time() - t0)))


def start_sqm_stats():
    threading.Thread(target=_sqm_stats_loop, name="sqm-stats", daemon=True).start()


def sqm_history(rng):
    return get_sqm_stats().view(rng, conf=load_sqm_conf())


# Bufferbloat test (around the guided speed test): latency to the latency
# monitor's target ~4/s while idle (SQM_BLOAT_IDLE s before), then during the
# download and the upload phase. Phases come from the speed test's progress
# events (JSON lines, stamped on arrival); without them, from the WAN
# throughput sampled next to the pings (the direction carrying >= half its
# peak), and as the last resort from fixed fractions of the test's duration.
# Grade on the latency the load ADDS: the worse direction's median loaded
# latency minus the median idle latency, with the Waveform bufferbloat test's
# thresholds: A+ < 5 ms, A < 30 ms, B < 60 ms, C < 200 ms, D < 400 ms, F >= 400 ms.
# Without any ping replies the speed test's own latency figures are used
# (idle ping, download / upload latency IQM: Ookla CLI 1.2+). Each finished
# run is kept (last SQM_TESTS_MAX, SQM_TESTS_FILE, root 0600, atomic).
SQM_TESTS_FILE = "/var/lib/tuxwall/sqm-tests.json"
SQM_TESTS_MAX = 50
SQM_TESTS_READ_MAX = 256 * 1024
SQM_BLOAT_IDLE = 5
SQM_BLOAT_INTERVAL = "0.25"
SQM_BLOAT_MIN_SAMPLES = 3
SQM_GRADES = ((5, "A+"), (30, "A"), (60, "B"), (200, "C"), (400, "D"))
SQM_SUGGEST_FACTOR = 0.93          # shaping limit = 93 % of the measured speed (the 90-95 % band)
SQM_SUGGEST_RUNS = 3
SQM_SUGGEST_DAYS = 30              # older runs don't count for suggestions
SQM_SUGGEST_CUT = 0.25             # lowering a limit by more than this needs ...
SQM_SUGGEST_AGREE = 0.15           # ... 2 line-speed runs within 15 % of each other, none that could not fill the line
SQM_CF_CEILING = 1000              # Mbit/s: Cloudflare's service tops out around here for one client - built-in runs
                                   # never lower a download limit above it (they may raise it); only Ookla may
_SQM_WINDOW_FRACTIONS = {"down": (0.15, 0.55), "up": (0.6, 1.0)}


def sqm_grade(added_ms):
    if added_ms is None:
        return None
    for limit, grade in SQM_GRADES:
        if added_ms < limit:
            return grade
    return "F"


class SqmPinger:
    """`ping -n -D -O -i 0.25 <target>` in the background -> [(ts, rtt_ms | None)],
    plus the WAN byte counters every 0.5 s -> [(ts, rx_bps, tx_bps)]."""

    def __init__(self, target, wan=""):
        self.target, self.wan = target, wan
        self.samples, self.rates = [], []
        self.proc = None
        self.done = threading.Event()
        self.threads = []

    def start(self):
        try:
            self.proc = subprocess.Popen(["ping", "-n", "-D", "-O", "-i", SQM_BLOAT_INTERVAL, "-W", "2", self.target],
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            self.threads.append(threading.Thread(target=self._read, name="sqm-ping", daemon=True))
        except OSError:
            self.proc = None
        if self.wan:
            self.threads.append(threading.Thread(target=self._rates, name="sqm-rates", daemon=True))
        for t in self.threads:
            t.start()
        return self

    def _read(self):
        for line in self.proc.stdout:
            s = sqm_parse_ping_line(line)
            if s is not None:
                self.samples.append(s)
            if len(self.samples) > 4000:
                break

    def _rates(self):
        prev = None
        while not self.done.is_set():
            c = BandwidthMonitor._read().get(self.wan)
            now = time.time()
            if c and prev and now > prev[0] and c["rx"] >= prev[1] and c["tx"] >= prev[2]:
                dt = now - prev[0]
                self.rates.append((now, (c["rx"] - prev[1]) * 8 / dt, (c["tx"] - prev[2]) * 8 / dt))
            prev = (now, c["rx"], c["tx"]) if c else None
            if len(self.rates) > 2000:
                break
            self.done.wait(0.5)

    def stop(self):
        self.done.set()
        p, self.proc = self.proc, None
        if p is not None:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                    p.wait(timeout=3)
                except Exception:
                    pass
        for t in self.threads:
            t.join(timeout=2)
        return list(self.samples), list(self.rates)


def sqm_parse_ping_line(line):
    """`[1733412345.123456] 64 bytes from ...: icmp_seq=1 ttl=57 time=11.2 ms`
    -> (ts, 11.2); "no answer yet for icmp_seq=N" -> (ts, None); else None."""
    m = re.match(r"^\[(\d+(?:\.\d+)?)\]\s+(.*)$", str(line or "").strip())
    if not m:
        return None
    rest = m.group(2)
    mt = re.search(r"\btime[=<]\s*(\d+(?:\.\d+)?)\s*ms", rest)
    if mt:
        return (float(m.group(1)), float(mt.group(1)))
    if "no answer yet" in rest:
        return (float(m.group(1)), None)
    return None


def sqm_run_speedtest(env, timeout=180, cmd=None):
    """Ookla CLI with JSON-lines output: progress events (ping / download /
    upload) arrive while it runs and are stamped on arrival -> phase marks
    {phase: [first, last]}; the "result" line is the document `-f json`
    prints. Returns (returncode, result | None, marks, text of the non-JSON /
    error lines). Ookla's licence flags only after an administrator accepted
    the terms (sqm_ookla_acceptance)."""
    if cmd is None:
        if sqm_ookla_acceptance() is None:
            raise RuntimeError(SQM_OOKLA_NOT_ACCEPTED)
        cmd = ["speedtest", "--accept-license", "--accept-gdpr", "-f", "jsonl"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    killed = threading.Event()

    def _kill():
        killed.set()
        try:
            proc.kill()
        except OSError:
            pass
    timer = threading.Timer(timeout, _kill)
    timer.daemon = True
    timer.start()
    marks, objs, other = {}, [], []
    try:
        for line in proc.stdout:
            now = time.time()
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                obj = None
            if not isinstance(obj, dict):
                other.append(line)
                other[:] = other[-40:]
                continue
            typ = obj.get("type")
            if typ in ("ping", "download", "upload"):
                m = marks.setdefault(typ, [now, now])
                m[1] = now
            elif typ == "result" or (typ is None and "download" in obj):
                objs.append(obj)
            elif typ == "log" and str(obj.get("level", "")).lower() == "error":
                other.append(str(obj.get("message") or ""))
        rc = proc.wait()
    finally:
        timer.cancel()
    if killed.is_set():
        raise RuntimeError("speedtest timed out after %d s" % timeout)
    result = objs[-1] if objs else None
    if result is None and other:
        try:
            doc = json.loads("\n".join(other))
            result = doc if isinstance(doc, dict) else None
        except ValueError:
            pass
    return rc, result, marks, "\n".join(other)


# --- Built-in speed test (3.5.0): Cloudflare's public speed test service ---
# No extra package (python3 stdlib only) and nothing redistributed: the same
# endpoints Cloudflare's own test at speed.cloudflare.com uses -
#   GET  /__down?bytes=N   N bytes of payload (bytes=0: a latency probe)
#   POST /__up             request body of N bytes, discarded
# Outbound HTTPS from the router only (no port opened), User-Agent
# "TuxWall/<version>". Per direction SQM_CF_PHASE s with parallel HTTP/1.1
# keep-alive streams (one thread each, 1 MiB reads / 256 KiB writes, so the
# GIL is released in the TLS / socket calls and a multi-Gbit line does not pin
# a core). One connection to Cloudflare carries only so much (a few dozen
# Mbit/s over a long path), so a multi-gigabit line needs many: the phase starts
# SQM_CF_STREAMS[0] streams and adds SQM_CF_STREAM_STEP more at a time, up to
# SQM_CF_STREAMS[1]. After each addition it waits SQM_CF_SETTLE s (the new
# connections' TLS handshake + TCP slow start) and then measures the total
# rate over SQM_CF_MEASURE s; it adds more while that rose by >= SQM_CF_GAIN
# over the previous step. When it did not and the newest streams carry less
# than SQM_CF_NEW_SHARE of the average stream (still starting up), it
# measures once more before judging - so a saturated line stops early and
# a line limited per connection fills all of them. Still rising with all
# streams busy, each still at >= SQM_CF_MAXED_SHARE of its rate a step
# before = "maxed": the line may be faster than the test can measure.
# Throughput = steady state: the bytes from SQM_CF_SETTLE s after the last
# added streams to the end of the phase (at least SQM_CF_STEADY_MIN s: no
# streams are added later than that), in Mbit/s. Download requests are the
# largest size Cloudflare serves (SQM_CF_DOWN_BYTES[0]: it answers 403 from
# 100 MB on), the next smaller size after a 400 / 403 / 413; uploads are
# SQM_CF_UP_BYTES. A phase stops at its deadline mid-request. Latency: the ping sampler of the
# Ookla flow (4/s), plus an HTTP probe (GET /__down?bytes=0, 4/s on its own
# connection) that stands in when ICMP gets no replies. The base URL is a
# module constant (the test harness points it at a loopback server).
SQM_CF_BASE = "https://speed.cloudflare.com"
SQM_CF_PHASE = 24
SQM_CF_STREAMS = (8, 32)           # streams at the start, the most
SQM_CF_STREAM_STEP = 8
SQM_CF_SETTLE = 2.0                # s after adding streams before measuring
SQM_CF_MEASURE = 1.5               # s measured per step
SQM_CF_GAIN = 0.05                 # adding paid off: the total rose by >= 5 %
SQM_CF_NEW_SHARE = 0.5             # newest streams below half the average stream: still starting, measure again
SQM_CF_STEADY_MIN = 5.0            # s of steady state at least
SQM_CF_MAXED_SHARE = 0.9           # "maxed": still rising with each stream at >= 90 % of its rate a step before
SQM_CF_DOWN_BYTES = (99_000_000, 50_000_000, 25_000_000)
SQM_CF_UP_BYTES = 10_000_000
SQM_CF_TIMEOUT = 85                # the whole built-in test, idle latency included
SQM_CF_IO_TIMEOUT = 6
SQM_CF_PROBE_EVERY = 0.25
_SQM_CF_SSL = None                 # ssl context; None = the system CAs (tests inject their own)
_SQM_CF_UP_BLOCK = None


def _sqm_cf_headers():
    return {"User-Agent": "TuxWall/%s" % TUXWALL_VERSION, "Accept-Encoding": "identity", "Connection": "keep-alive"}


def _sqm_cf_conn(base=None, timeout=SQM_CF_IO_TIMEOUT):
    import http.client
    u = urllib.parse.urlsplit(base or SQM_CF_BASE)
    if u.scheme == "https":
        import ssl
        ctx = _SQM_CF_SSL or ssl.create_default_context()
        return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx), u.path.rstrip("/")
    if u.scheme == "http":
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout), u.path.rstrip("/")
    raise ValueError("bad speed test URL")


def _sqm_cf_reason(exc):
    """A short, clean reason for a failed request (never a traceback)."""
    if isinstance(exc, socket.gaierror):
        return "no DNS answer for %s (no internet?)" % (urllib.parse.urlsplit(SQM_CF_BASE).hostname or "the server")
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timed out"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
        return "connection reset"
    if isinstance(exc, OSError) and exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        return "network unreachable (no internet?)"
    if exc.__class__.__name__ in ("SSLError", "SSLCertVerificationError"):
        return "TLS error (%s)" % (getattr(exc, "reason", None) or "certificate")
    msg = str(exc).strip()
    return (exc.__class__.__name__ + (": " + msg if msg else ""))[:120]


class SqmCfError(RuntimeError):
    pass


def sqm_cf_preflight(base=None):
    """One GET /__down?bytes=0: reachable? -> (rtt_ms, colo) or SqmCfError."""
    try:
        conn, path = _sqm_cf_conn(base)
        try:
            t0 = time.time()
            conn.request("GET", path + "/__down?bytes=0", headers=_sqm_cf_headers())
            resp = conn.getresponse()
            resp.read(65536)
            rtt = (time.time() - t0) * 1000.0
            if resp.status != 200:
                raise SqmCfError("Cloudflare's speed test answered HTTP %d" % resp.status)
            ray = resp.getheader("cf-ray") or ""
            m = re.search(r"-([A-Z]{3})$", ray.strip())
            return round(rtt, 1), (m.group(1) if m else "")
        finally:
            conn.close()
    except SqmCfError:
        raise
    except Exception as exc:
        raise SqmCfError("Cloudflare's speed test (%s) is unreachable: %s"
                         % (urllib.parse.urlsplit(base or SQM_CF_BASE).hostname, _sqm_cf_reason(exc)))


class SqmHttpProbe:
    """GET /__down?bytes=0 every SQM_CF_PROBE_EVERY s on one keep-alive
    connection -> [(ts, rtt_ms | None)] (the HTTP stand-in for ping)."""

    def __init__(self, base=None):
        self.base = base
        self.samples = []
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, name="sqm-cf-probe", daemon=True)

    def start(self):
        self.thread.start()
        return self

    def _run(self):
        conn = path = None
        while not self.done.is_set() and len(self.samples) < 2000:
            t0 = time.time()
            try:
                if conn is None:
                    conn, path = _sqm_cf_conn(self.base, timeout=2)
                conn.request("GET", path + "/__down?bytes=0", headers=_sqm_cf_headers())
                resp = conn.getresponse()
                resp.read(65536)
                self.samples.append((t0, round((time.time() - t0) * 1000.0, 2) if resp.status == 200 else None))
            except Exception:
                self.samples.append((t0, None))
                try:
                    conn and conn.close()
                except Exception:
                    pass
                conn = None
            self.done.wait(max(0.0, SQM_CF_PROBE_EVERY - (time.time() - t0)))
        try:
            conn and conn.close()
        except Exception:
            pass

    def stop(self):
        self.done.set()
        self.thread.join(timeout=3)
        return list(self.samples)


class SqmCfPhase:
    """One direction ("down" | "up") of the built-in test: parallel streams
    until the deadline; .run() -> summary dict."""

    def __init__(self, direction, duration, base=None, on_progress=None):
        self.dir, self.duration, self.base = direction, float(duration), base
        self.on_progress = on_progress
        self.stop = threading.Event()
        self.counts, self.conns, self.threads = [], [], []
        self.errors, self.statuses = [], []
        self.ok = 0                        # requests answered 200 (an upload counts what it handed to the socket)
        self.size_i = 0                    # index into SQM_CF_DOWN_BYTES
        self.lock = threading.Lock()

    def _smaller(self, size):
        """A download of `size` bytes was refused as too large: use the next
        smaller size (False when there is none)."""
        with self.lock:
            sizes = SQM_CF_DOWN_BYTES
            if sizes[self.size_i] < size:
                return True                # another stream stepped down already
            if self.size_i + 1 < len(sizes):
                self.size_i += 1
                return True
            return False

    def _add_stream(self):
        with self.lock:
            k = len(self.counts)
            self.counts.append(0)
            self.conns.append(None)
        t = threading.Thread(target=self._stream, args=(k,), name="sqm-cf-%s%d" % (self.dir, k), daemon=True)
        self.threads.append(t)
        t.start()

    def _err(self, msg):
        with self.lock:
            if len(self.errors) < 20:
                self.errors.append(msg)

    def _stream(self, k):
        global _SQM_CF_UP_BLOCK
        conn = None
        fails = 0
        buf = bytearray(1 << 20)
        mv = memoryview(buf)
        if self.dir == "up" and _SQM_CF_UP_BLOCK is None:
            _SQM_CF_UP_BLOCK = os.urandom(256 * 1024)      # incompressible; the same block over and over
        block = memoryview(_SQM_CF_UP_BLOCK or b"")
        while not self.stop.is_set():
            try:
                if conn is None:
                    conn, path = _sqm_cf_conn(self.base)
                    with self.lock:
                        self.conns[k] = conn
                if self.dir == "down":
                    size = SQM_CF_DOWN_BYTES[self.size_i]
                    conn.request("GET", "%s/__down?bytes=%d" % (path, size), headers=_sqm_cf_headers())
                    resp = conn.getresponse()
                    if resp.status != 200:
                        resp.read(65536)
                        if resp.status in (400, 403, 413) and self._smaller(size):
                            if resp.will_close or not resp.isclosed():
                                conn.close()
                                conn = None
                            continue
                        self.statuses.append(resp.status)
                        raise SqmCfError("HTTP %d" % resp.status)
                    self.ok += 1
                    while not self.stop.is_set():
                        n = resp.readinto(mv)
                        if not n:
                            break
                        self.counts[k] += n
                    if self.stop.is_set():
                        break
                else:
                    conn.putrequest("POST", path + "/__up", skip_accept_encoding=True)
                    for h, v in _sqm_cf_headers().items():
                        if h != "Accept-Encoding":
                            conn.putheader(h, v)
                    conn.putheader("Content-Type", "application/octet-stream")
                    conn.putheader("Content-Length", str(SQM_CF_UP_BYTES))
                    conn.endheaders()
                    left = SQM_CF_UP_BYTES
                    while left > 0 and not self.stop.is_set():
                        chunk = block[:min(len(block), left)]
                        conn.send(chunk)
                        left -= len(chunk)
                        self.counts[k] += len(chunk)
                    if self.stop.is_set():
                        break
                    resp = conn.getresponse()
                    resp.read(65536)
                    if resp.status != 200:
                        self.statuses.append(resp.status)
                        raise SqmCfError("HTTP %d" % resp.status)
                    self.ok += 1
                fails = 0
            except Exception as exc:
                if self.stop.is_set():
                    break
                self._err(_sqm_cf_reason(exc) if not isinstance(exc, SqmCfError) else str(exc))
                try:
                    conn and conn.close()
                except Exception:
                    pass
                conn = None
                fails += 1
                if fails >= 5:
                    break
                self.stop.wait(0.3 * fails)
        try:
            conn and conn.close()
        except Exception:
            pass

    def _abort(self):
        self.stop.set()
        with self.lock:
            conns = list(self.conns)
        for c in conns:
            s = getattr(c, "sock", None)
            if s is not None:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        for t in self.threads:
            t.join(timeout=3)

    def _add(self, n):
        k0 = len(self.counts)
        for _ in range(max(0, min(n, SQM_CF_STREAMS[1] - k0))):
            self._add_stream()
        return k0, len(self.counts)

    def run(self):
        t0 = time.time()
        end = t0 + self.duration
        samples = [(t0, 0)]
        newest = self._add(SQM_CF_STREAMS[0])        # [first, last) index of the newest streams
        last_add = t0
        snap = None                                  # (t, per-stream byte counts) when the step's window opened
        prev, prev_n = None, 1                       # total rate (bits/s) + streams of the previous step
        again = ramping = True
        maxed = False
        steps = []                                   # [streams, Mbit/s] per judged step
        try:
            while True:
                now = time.time()
                if now >= end:
                    break
                time.sleep(min(0.25, end - now))
                now = time.time()
                counts = list(self.counts)
                samples.append((now, sum(counts)))
                if ramping and snap is None and now >= last_add + SQM_CF_SETTLE:
                    snap = (now, counts)
                elif ramping and snap is not None and now - snap[0] >= SQM_CF_MEASURE:
                    dt, old = now - snap[0], snap[1]
                    n = len(old)
                    rate = (sum(counts[:n]) - sum(old)) * 8.0 / dt
                    gained = prev is None or rate >= prev * (1 + SQM_CF_GAIN)
                    fresh = (sum(counts[i] - old[i] for i in range(*newest)) * 8.0 / dt / max(1, newest[1] - newest[0])
                             if newest[1] <= n else 0.0)
                    if not gained and again and n and fresh < SQM_CF_NEW_SHARE * rate / n:
                        again = False                # the newest streams are still starting: once more
                        snap = (now, counts)
                    else:
                        steps.append([n, round(rate / 1e6, 1)])
                        if gained and n < SQM_CF_STREAMS[1] and end - now >= SQM_CF_SETTLE + SQM_CF_STEADY_MIN:
                            newest = self._add(SQM_CF_STREAM_STEP)
                            last_add, snap, prev, prev_n, again = now, None, rate, n, True
                        else:
                            ramping = False
                            # still rising and each connection still carries what it did a step ago
                            # (no shared bottleneck in sight): more connections would likely measure more
                            maxed = bool(gained and prev and rate / n >= SQM_CF_MAXED_SHARE * prev / prev_n)
                if self.on_progress is not None and len(samples) % 4 == 0:
                    self.on_progress(self.dir, _sqm_cf_rate(samples, now - 1.0, now), len(self.counts))
                if not any(t.is_alive() for t in self.threads):
                    break              # every stream gave up
        finally:
            self._abort()
        t1 = samples[-1][0]
        if ramping and snap is None:
            maxed = False                            # ran out of time while streams were starting
        a = last_add + SQM_CF_SETTLE
        if t1 - a < SQM_CF_STEADY_MIN:
            a = max(t0 + SQM_CF_SETTLE, t1 - SQM_CF_STEADY_MIN)
        rate = _sqm_cf_rate(samples, a, t1) if t1 - a >= 1.0 else None
        if not self.ok and self.errors:
            rate = None                    # nothing was accepted (an upload's bytes only reached socket buffers)
        total = samples[-1][1]
        n = len(self.counts)
        return {"dir": self.dir, "t0": t0, "t1": t1, "steady": [a, t1], "bps": rate if rate else None,
                "bytes": total, "streams": n, "maxed": bool(maxed and rate),
                "per_stream_bps": rate / n if rate and n else None, "steps": steps,
                "errors": list(self.errors), "statuses": list(self.statuses), "ok": self.ok,
                "down_bytes": SQM_CF_DOWN_BYTES[self.size_i] if self.dir == "down" else None,
                "samples": samples}


def _sqm_cf_rate(samples, a, b):
    """Bits/s between times a and b from cumulative (t, bytes) samples."""
    win = [s for s in samples if a <= s[0] <= b]
    if len(win) < 2 or win[-1][0] <= win[0][0]:
        return None
    return (win[-1][1] - win[0][1]) * 8.0 / (win[-1][0] - win[0][0])


def sqm_run_cloudflare(colo="", base=None, on_stage=None, deadline=None):
    """Download then upload phase -> (result in the Ookla CLI's shape, marks,
    warnings). Marks = the steady-state windows (loaded latency)."""
    def stage(d, bps, n):
        if on_stage is not None:
            on_stage("%s through Cloudflare - %d connections, %s" % ("Download" if d == "down" else "Upload", n,
                                                                      ("%.0f Mbps" % (bps / 1e6)) if bps else "starting"))
    out, marks, warnings = {}, {}, []
    phases = {}
    for d in ("down", "up"):
        left = (deadline - time.time() - 3) if deadline else SQM_CF_PHASE
        dur = min(SQM_CF_PHASE, left)
        if dur < SQM_CF_SETTLE + 3:
            warnings.append("%s skipped: the test ran out of time" % ("Download" if d == "down" else "Upload"))
            continue
        ph = SqmCfPhase(d, dur, base=base, on_progress=stage).run()
        phases[d] = ph
        if ph["bps"]:
            marks["download" if d == "down" else "upload"] = list(ph["steady"])
        else:
            why = ("HTTP %d" % ph["statuses"][-1]) if ph["statuses"] else ph["errors"][-1] if ph["errors"] else "no data"
            warnings.append("%s failed: %s" % ("Download" if d == "down" else "Upload", why))
    if not any(p.get("bps") for p in phases.values()):
        errs = [e for p in phases.values() for e in p["errors"]]
        codes = [c for p in phases.values() for c in p["statuses"]]
        why = ("Cloudflare answered HTTP %d" % max(set(codes), key=codes.count) if codes
               else errs[-1] if errs else "no answer")
        raise SqmCfError("The built-in speed test got no data from Cloudflare: %s" % why)
    for d, key in (("down", "download"), ("up", "upload")):
        p = phases.get(d) or {}
        out[key] = ({"bandwidth": int(p["bps"] / 8), "bytes": p["bytes"], "streams": p["streams"], "maxed": p["maxed"],
                     "per_stream": int(p["per_stream_bps"] / 8)} if p.get("bps") else None)
        if p.get("bps") and p["maxed"]:
            warnings.append(sqm_maxed_note(d, p["streams"]))
    out["server"] = {"name": "Cloudflare" + (" " + colo if colo else "")}
    out["engine"] = "cloudflare"
    return out, marks, warnings


def _sqm_lat_stats(xs, total=None):
    got = sorted(x for x in xs if x is not None)
    total = len(xs) if total is None else total
    if len(got) < SQM_BLOAT_MIN_SAMPLES:
        return {"n": len(got), "median": None, "p95": None, "loss": None}

    def pct(p):
        r = p / 100.0 * (len(got) - 1)
        lo, hi = int(r), min(len(got) - 1, int(r) + 1)
        return got[lo] + (got[hi] - got[lo]) * (r - lo)
    return {"n": len(got), "median": round(pct(50), 1), "p95": round(pct(95), 1),
            "loss": round(100.0 * (total - len(got)) / total, 1) if total else None}


def sqm_bloat_windows(marks, rates, st_win):
    """Loaded windows {"down": (a, b), "up": (a, b)} and how they were found."""
    if marks.get("download") or marks.get("upload"):
        w = {}
        if marks.get("download"):
            w["down"] = (marks["download"][0], marks["download"][1])
        if marks.get("upload"):
            w["up"] = (marks["upload"][0], marks["upload"][1])
        return w, "progress"
    st0, st1 = st_win
    inside = [r for r in rates or [] if st0 <= r[0] <= st1]
    if inside:
        w = {}
        for d, k, o in (("down", 1, 2), ("up", 2, 1)):
            peak = max(r[k] for r in inside)
            hot = [r[0] for r in inside if peak > 0 and r[k] >= 0.5 * peak and r[k] > r[o]]
            if len(hot) >= 2:
                w[d] = (hot[0] - 0.5, hot[-1])
        if w:
            return w, "throughput"
    span = st1 - st0
    if span <= 0:
        return {}, "none"
    return {d: (st0 + a * span, st0 + b * span) for d, (a, b) in _SQM_WINDOW_FRACTIONS.items()}, "time"


def sqm_bufferbloat(samples, idle_win, marks, rates, st_win, result=None, shaped=False):
    """Idle / loaded latency (median, p95, loss), added latency and grade."""
    samples = samples or []
    idle = [s[1] for s in samples if idle_win[0] <= s[0] < idle_win[1]]
    wins, method = sqm_bloat_windows(marks or {}, rates, st_win)
    out = {"method": method, "idle": _sqm_lat_stats(idle), "source": "ping"}
    for d in SQM_DIRS:
        w = wins.get(d)
        out[d] = _sqm_lat_stats([s[1] for s in samples if w and w[0] <= s[0] <= w[1]])
    if out["idle"]["median"] is None and result:
        # no ping replies (ping missing / ICMP filtered): the speed test's own latency
        ping = result.get("ping") or {}
        idle_ms = ping.get("latency") if isinstance(ping.get("latency"), (int, float)) else None
        if idle_ms is not None:
            out["source"] = "speedtest"
            out["method"] = "speedtest"
            out["idle"] = {"n": None, "median": round(idle_ms, 1), "p95": None, "loss": None}
            for d, key in (("down", "download"), ("up", "upload")):
                lat = ((result.get(key) or {}).get("latency") or {})
                iqm = lat.get("iqm") if isinstance(lat.get("iqm"), (int, float)) else None
                out[d] = {"n": None, "median": round(iqm, 1) if iqm is not None else None,
                          "p95": round(lat["high"], 1) if isinstance(lat.get("high"), (int, float)) else None, "loss": None}
    base = out["idle"]["median"]
    for d in SQM_DIRS:
        med = out[d]["median"]
        out["added_" + d] = round(max(0.0, med - base), 1) if med is not None and base is not None else None
    adds = [out["added_" + d] for d in SQM_DIRS if out["added_" + d] is not None]
    out["added_ms"] = max(adds) if adds else None
    out["grade"] = sqm_grade(out["added_ms"])
    out["shaped"] = bool(shaped)   # False: the line itself (shaping lifted); True: through CAKE
    return out


def sqm_test_record(now, down_mbps, up_mbps, bloat, conf, result=None, shaped=False, engine="ookla"):
    b = bloat or {}

    def lat(k):
        x = b.get(k) or {}
        return {"median": x.get("median"), "p95": x.get("p95")}
    server = ((result or {}).get("server") or {}).get("name") if isinstance((result or {}).get("server"), dict) else None
    rec = {"t": int(now), "down": round(float(down_mbps), 1), "up": round(float(up_mbps), 1),
           "idle": lat("idle"), "dl": lat("down"), "ul": lat("up"), "added": b.get("added_ms"),
           "grade": b.get("grade"), "method": b.get("method"), "shaped": bool(shaped),
           "engine": engine if engine in SQM_ENGINES else "ookla",
           "limits": {"down": conf.get("down_mbit"), "up": conf.get("up_mbit")},
           "server": str(server)[:60] if server else ""}
    if engine == "cloudflare" and isinstance(result, dict):
        # the built-in engine: connections used, Mbit/s per connection, all busy while still rising
        ph = {d: result.get(k) if isinstance(result.get(k), dict) else {} for d, k in (("down", "download"), ("up", "upload"))}
        rec["streams"] = {d: ph[d].get("streams") if _bw_uint(ph[d].get("streams")) else None for d in SQM_DIRS}
        rec["per_stream_mbps"] = {d: round(ph[d]["per_stream"] * 8 / 1e6, 1) if _sqm_num(ph[d].get("per_stream")) and ph[d].get("per_stream")
                                  else None for d in SQM_DIRS}
        dirs = [d for d in SQM_DIRS if ph[d].get("maxed") is True]
        rec["maxed"] = bool(dirs)
        if dirs:
            rec["maxed_dirs"] = dirs
    return rec


def _sqm_test_valid(t):
    def lat_ok(x):
        return isinstance(x, dict) and set(x) <= {"median", "p95"} and all(_sqm_num(v) for v in x.values())
    lim = t.get("limits") if isinstance(t, dict) else None
    return (isinstance(t, dict) and _bw_uint(t.get("t")) and all(isinstance(t.get(k), (int, float)) and not isinstance(t.get(k), bool)
                                                                 and 0 < t[k] <= 100000 for k in ("down", "up"))
            and all(lat_ok(t.get(k)) for k in ("idle", "dl", "ul")) and _sqm_num(t.get("added"))
            and t.get("grade") in (None, "A+", "A", "B", "C", "D", "F") and isinstance(t.get("method"), (str, type(None)))
            and isinstance(lim, dict) and all(v is None or _bw_uint(v) for v in lim.values())
            and isinstance(t.get("shaped", False), bool) and t.get("engine", "ookla") in SQM_ENGINES
            and isinstance(t.get("server", ""), str) and len(t.get("server", "")) <= 60
            and _sqm_test_extra_valid(t))


def _sqm_test_extra_valid(t):
    """The built-in engine's fields (3.5.1, optional): streams, per_stream_mbps, maxed, maxed_dirs."""
    def per_dir(v, ok):
        return v is None or (isinstance(v, dict) and set(v) <= set(SQM_DIRS) and all(x is None or ok(x) for x in v.values()))
    return (per_dir(t.get("streams"), lambda x: _bw_uint(x) and x <= 256)
            and per_dir(t.get("per_stream_mbps"), lambda x: _sqm_num(x) and x <= 100000)
            and isinstance(t.get("maxed", False), bool)
            and (t.get("maxed_dirs") is None or (isinstance(t["maxed_dirs"], list) and len(t["maxed_dirs"]) <= 2
                                                 and all(d in SQM_DIRS for d in t["maxed_dirs"]))))


class SqmTests:
    def __init__(self, path=None):
        self.path = path or SQM_TESTS_FILE
        self.lock = threading.Lock()
        self.tests = []
        self.dirty = False
        self.load()

    def load(self):
        try:
            with open(self.path, "rb") as f:
                raw = f.read(SQM_TESTS_READ_MAX + 1)
            if len(raw) > SQM_TESTS_READ_MAX:
                raise ValueError("larger than %d bytes" % SQM_TESTS_READ_MAX)
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict) or doc.get("v") != 1 or not isinstance(doc.get("tests"), list):
                raise ValueError("unknown format")
            tests = [t for t in doc["tests"] if _sqm_test_valid(t)]
            if len(tests) != len(doc["tests"]):
                raise ValueError("bad test record")
            with self.lock:
                self.tests = sorted(tests, key=lambda t: t["t"])[-SQM_TESTS_MAX:]
            return True
        except FileNotFoundError:
            return False
        except (OSError, ValueError, TypeError, AttributeError, UnicodeDecodeError) as exc:
            print("[sqm-tests] ignoring %s: %s" % (self.path, exc), flush=True)
            return False

    def add(self, rec):
        if not _sqm_test_valid(rec):
            raise ValueError("bad test record")
        with self.lock:
            self.tests = (self.tests + [rec])[-SQM_TESTS_MAX:]
            data = json.dumps({"v": 1, "tests": self.tests}, separators=(",", ":"))
            self.dirty = False
        return _sqm_write_json(self.path, data, "sqm-tests", self)

    def list(self):
        with self.lock:
            return [dict(t) for t in self.tests]


_SQM_TESTS = None
_SQM_TESTS_LOCK = threading.Lock()


def get_sqm_tests():
    global _SQM_TESTS
    with _SQM_TESTS_LOCK:
        if _SQM_TESTS is None:
            _SQM_TESTS = SqmTests()
        return _SQM_TESTS


def sqm_limit_suggestion(tests, conf=None, now=None):
    """Shaping limits from the measured speeds: SQM_SUGGEST_FACTOR x the
    median of the last SQM_SUGGEST_RUNS line-speed runs of the last
    SQM_SUGGEST_DAYS days (fewer runs: what there is). Runs with shaping on
    measured the limits themselves: ignored. A limit that would drop by more
    than SQM_SUGGEST_CUT without 2 agreeing runs, or after a run that could
    not fill the line, stays as it is ("held", with a note why). Only runs of
    the newest run's engine count (sqm_engine_runs); a built-in run never
    lowers a download limit above SQM_CF_CEILING."""
    engine, runs = sqm_engine_runs(sqm_line_runs(tests, now))
    runs = runs[-SQM_SUGGEST_RUNS:]
    if not runs:
        return None
    md, mu = _sqm_median([t["down"] for t in runs]), _sqm_median([t["up"] for t in runs])
    conf = conf or {}
    out = {"runs": len(runs), "times": [t["t"] for t in runs], "factor": SQM_SUGGEST_FACTOR,
           "measured_down": round(md, 1), "measured_up": round(mu, 1),
           "range_down": [min(t["down"] for t in runs), max(t["down"] for t in runs)],
           "range_up": [min(t["up"] for t in runs), max(t["up"] for t in runs)],
           "down_mbit": max(1, min(10000, int(md * SQM_SUGGEST_FACTOR))),
           "up_mbit": max(1, min(10000, int(mu * SQM_SUGGEST_FACTOR))),
           "current_down": conf.get("down_mbit"), "current_up": conf.get("up_mbit"),
           "days": SQM_SUGGEST_DAYS, "held": {}, "notes": [], "engine": engine,
           "maxed": any(t.get("maxed") for t in runs)}
    for d in SQM_DIRS:
        cur = conf.get(d + "_mbit")
        why = sqm_cut_check(runs, d, out[d + "_mbit"], cur, engine)
        if why:
            out["held"][d] = why
            out[d + "_mbit"] = int(cur)
            out["notes"].append(sqm_hold_note(d, why, [t[d] for t in runs], cur))
    return out


def sqm_tests_view():
    conf = load_sqm_conf()
    tests = get_sqm_tests().list()
    return {"ok": True, "tests": tests, "max": SQM_TESTS_MAX, "suggestion": sqm_limit_suggestion(tests, conf),
            "suggest_days": SQM_SUGGEST_DAYS,
            "grades": [[lim, g] for lim, g in SQM_GRADES] + [[None, "F"]],
            "limits": {"down": conf.get("down_mbit"), "up": conf.get("up_mbit")}}
