"""Firewall (ufw): the rule list and counters, add/delete/reorder, enable,
default policies and logging with the 60 s confirm-or-revert window, the
baseline, the guard + snapshot history (fw_guard.py / fw_snap.py) and the
findings / suggestions / hit counters / guarded edit (fw_lint, fw_edit,
fw_hits). Moved out of api_server.py unchanged (3.6.0 split): api_server.py
serves the /api/firewall routes and starts the hit sampler from main().

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__).
"""
import json
import os
from datetime import datetime
import re
import subprocess
import threading
import time

_host = None


def bind(host):
    global _host
    _host = host


_FW_IFACE_RE = re.compile(r"\bon\s+(\S+)")
_FW_PORT_PROTO_RE = re.compile(r"(\d+(?:[:,-]\d+)*)\s*/\s*(tcp6|udp6|tcp|udp|tcp\|udp|ah|esp|gre|ipv6|igmp|sctp)\s*$", re.IGNORECASE)


def _parse_rule_side(text):
    """Parse one side of a ufw rule ('Anywhere on enp3s0', '10.0.0.0/24',
    '80,443/tcp') into structured fields for the advanced firewall UI."""
    text = (text or "").strip()
    iface = None
    m = _FW_IFACE_RE.search(text)
    if m:
        iface = m.group(1)
        text = (text[:m.start()] + " " + text[m.end():]).strip()
    v6 = "(v6)" in text
    text = text.replace(" (v6)", "").replace("(v6)", "").strip()
    port = None
    proto = None
    m = _FW_PORT_PROTO_RE.search(text)
    if m:
        port = m.group(1)
        proto = m.group(2).lower()
        text = text[:m.start()].strip()
    elif text and re.fullmatch(r"\d+([:,]\d+)*", text):
        # bare port list e.g. '53' or '80,443'
        port = text
        text = ""
    if text == "Anywhere":
        text = "any"
    # '10.0.0.5 53' style (destination host + port)
    m = re.match(r"^(\S+)\s+(\d+(?:[:,-]\d+)*)$", text)
    if m and m.group(1) != "any":
        text = m.group(1)
        if not port:
            port = m.group(2)
    return {"addr": text or "any", "iface": iface, "port": port,
            "proto": proto, "v6": v6}


def _ufw_log_traffic():
    """Allow/block counts, top sources/ports and recent events from the
    last 512 KB of ufw.log (Firewall page; block count for integrations)."""
    traffic = {"allow": 0, "block": 0, "top_sources": [], "top_ports": [], "recent": []}
    sources = {}
    ports = {}
    events = []
    blocks = []         # (unix time, port) of each counted block, for the timeline
    try:
        with open("/var/log/ufw.log", "r", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 524288))
            text = f.read()
    except Exception:
        text = ""

    for line in text.splitlines():
        m = _host.EVENT_RE.match(line.strip())
        if not m:
            continue
        g = m.groupdict()
        action = g["action"]
        if action == "ALLOW":
            traffic["allow"] += 1
        else:
            traffic["block"] += 1
        if action == "BLOCK" and g["proto"] != "2":
            sources[g["src"]] = sources.get(g["src"], 0) + 1
            if g["dpt"]:
                port = g["dpt"] + "/" + (g["proto"] or "")
            elif g["proto"]:
                port = g["proto"]
            else:
                port = "?"
            ports[port] = ports.get(port, 0) + 1
            t = _ufw_ts(g["ts"])
            if t is not None:
                blocks.append((t, port))
        events.append({
            "ts": g["ts"], "action": action, "in": g["in"], "out": g["out"],
            "src": g["src"], "dst": g["dst"], "proto": g["proto"],
            "spt": g["spt"], "dpt": g["dpt"],
        })

    traffic["top_sources"] = [
        {"ip": k, "count": v}
        for k, v in sorted(sources.items(), key=lambda x: -x[1])[:10]
    ]
    traffic["top_ports"] = [
        {"port": k, "count": v}
        for k, v in sorted(ports.items(), key=lambda x: -x[1])[:10]
    ]
    traffic["recent"] = events[-25:]
    traffic["timeline"] = _block_timeline(blocks, [p["port"] for p in traffic["top_ports"][:FW_TIMELINE_PORTS]])
    return traffic


FW_TIMELINE_PORTS = 5
FW_TIMELINE_STEPS = (60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600)
FW_TIMELINE_MAX = 48


def _ufw_ts(ts):
    """ufw.log timestamp (RFC 3339, e.g. 2026-12-20T04:20:39.750557-05:00) -> unix time."""
    try:
        return datetime.fromisoformat(ts).timestamp()
    except (TypeError, ValueError):
        return None


def _block_timeline(blocks, top_ports):
    """Blocked events of the log window per time bucket, split by the top
    ports (+ "other"): Firewall > Traffic "Blocked over time". The window is
    what the last 512 KB of ufw.log covers, so the bucket size follows it."""
    if not blocks:
        return {"step": 0, "t0": None, "t1": None, "ports": top_ports, "rows": []}
    t0, t1 = min(b[0] for b in blocks), max(b[0] for b in blocks)
    span = max(60.0, t1 - t0)
    step = next((s for s in FW_TIMELINE_STEPS if span / s <= FW_TIMELINE_MAX), FW_TIMELINE_STEPS[-1])
    base = int(t0 // step) * step
    n = int((t1 - base) // step) + 1
    idx = {p: i for i, p in enumerate(top_ports)}
    rows = [[base + i * step] + [0] * (len(top_ports) + 1) for i in range(n)]
    for t, port in blocks:
        rows[int((t - base) // step)][1 + idx.get(port, len(top_ports))] += 1
    return {"step": step, "t0": t0, "t1": t1, "ports": top_ports, "rows": rows}


def build_firewall():
    try:
        proc = subprocess.run(
            ["ufw", "status", "numbered"],
            capture_output=True, text=True, timeout=10,
        )
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if proc.returncode != 0:
        return {"ok": False, "error": (proc.stderr or "ufw failed").strip()}

    # "Default:" and "Logging:" lines only appear in verbose output
    try:
        vproc = subprocess.run(
            ["ufw", "status", "verbose"],
            capture_output=True, text=True, timeout=10,
        )
    except Exception:
        vproc = None

    # Verbose output carries the Status/Logging/Default header lines the
    # numbered output lacks, but it also repeats every rule line without a
    # number — parsing rules from both made each rule appear twice in the
    # table. Header lines come from verbose; rules come only from numbered.
    status = ""
    logging_state = ""
    defaults = {}
    for line in ((vproc.stdout if vproc and vproc.returncode == 0 else "")
                 .splitlines()):
        ls = line.strip()
        if not ls:
            continue
        if ls.startswith("Status:"):
            status = ls.split(":", 1)[1].strip()
        elif ls.startswith("Logging:"):
            logging_state = ls.split(":", 1)[1].strip()
        elif ls.startswith("Default:"):
            for part in ls.split(":", 1)[1].split(","):
                m = re.match(r"\s*(\w+)\s*\((\w+)\)", part)
                if m:
                    defaults[m.group(2)] = m.group(1)

    rules = []
    for line in proc.stdout.splitlines():
        ls = line.strip()
        if not ls:
            continue
        # Column-split on 2+ spaces breaks when a long "To" value leaves
        # only one space before the action word; pivot on the action
        # keyword instead so every line parses the same way.
        m = re.match(r"^(?P<to>.+?)\s+(?P<verb>ALLOW|DENY|LIMIT|REJECT)"
                     r"(?:\s+(?P<dir>IN|OUT|FWD))?\s+(?P<from>.+)$", ls)
        if not m:
            continue
        to = m.group("to").strip()
        num = None
        nm = re.match(r"^\[\s*(\d+)\]\s+(.*)$", to)
        if nm:
            num = int(nm.group(1))
            to = nm.group(2).strip()
        action_words = ([m.group("verb"), m.group("dir")]
                        if m.group("dir") else [m.group("verb")])
        from_text = m.group("from").strip()
        src = _parse_rule_side(from_text)
        dst = _parse_rule_side(to)
        rules.append({
            "number": num,
            "to": to,
            "action": " ".join(action_words),
            "from": from_text,
            # structured fields for the advanced UI
            "verb": action_words[0].upper(),
            "direction": (action_words[1].upper()
                          if len(action_words) > 1 else None),
            "iface": dst["iface"] or src["iface"],
            "proto": dst["proto"] or src["proto"],
            "port": dst["port"] or src["port"],
            "src": src["addr"],
            "dst": dst["addr"],
            "v6": src["v6"] or dst["v6"],
        })

    traffic = _ufw_log_traffic()
    _fw_annotate_rules(rules)

    return {
        "ok": True,
        "status": status,
        "logging": logging_state,
        "defaults": defaults,
        "rules": rules,
        "traffic": traffic,
        "counters": _firewall_counters(),
    }


_FW_COUNTER_CACHE = {"at": 0.0, "data": None}
_FW_COUNTER_LOCK = threading.Lock()


def _firewall_counters():
    """Lifetime packet/byte counters for inbound traffic (IPv4 + IPv6):
    accepted by an explicit ufw rule vs dropped by the default-deny policy.
    UFW only logs blocks, so counters are the only source for allow vs block.
    Read-only (iptables -L -v -x); cached for 10 s."""
    now = time.time()
    with _FW_COUNTER_LOCK:
        if _FW_COUNTER_CACHE["data"] is not None and now - _FW_COUNTER_CACHE["at"] < 10:
            return _FW_COUNTER_CACHE["data"]
    out = {"allowed_packets": 0, "allowed_bytes": 0,
           "blocked_packets": 0, "blocked_bytes": 0, "at": int(now), "ok": False}
    for binary, prefix in (("iptables", "ufw"), ("ip6tables", "ufw6")):
        for chain, kind in (("%s-user-input" % prefix, "allowed"),
                            ("%s-before-input" % prefix, None),
                            ("INPUT", "policy")):
            try:
                proc = subprocess.run([binary, "-w", "2", "-L", chain, "-v", "-x", "-n"],
                                      capture_output=True, text=True, timeout=5)
            except Exception:
                continue
            if proc.returncode != 0:
                continue
            lines = proc.stdout.splitlines()
            if kind == "policy":
                # "Chain INPUT (policy DROP 123 4567 bytes)" - packets the
                # default policy dropped after every ufw chain declined them.
                m = re.search(r"policy \w+ (\d+) packets?, (\d+) bytes", lines[0] if lines else "")
                if not m:
                    m = re.search(r"policy DROP (\d+) (\d+)", lines[0] if lines else "")
                if m:
                    out["blocked_packets"] += int(m.group(1))
                    out["blocked_bytes"] += int(m.group(2))
                    out["ok"] = True
                continue
            if kind is None:
                # Explicit drops in ufw-before-input (invalid packets etc.).
                for ln in lines[2:]:
                    f = ln.split()
                    if len(f) >= 3 and f[2] in ("DROP", "REJECT") and f[0].isdigit():
                        out["blocked_packets"] += int(f[0])
                        out["blocked_bytes"] += int(f[1])
                continue
            for ln in lines[2:]:
                f = ln.split()
                if len(f) >= 3 and f[2] == "ACCEPT" and f[0].isdigit():
                    out["allowed_packets"] += int(f[0])
                    out["allowed_bytes"] += int(f[1])
                    out["ok"] = True
    with _FW_COUNTER_LOCK:
        _FW_COUNTER_CACHE["at"] = now
        _FW_COUNTER_CACHE["data"] = out
    return out


def add_firewall_rule(rule_text, client_ip=""):
    """Add a ufw rule, e.g. 'allow 8080/tcp' or
    'allow in on wg0 from 10.0.0.0/24 to any port 53 proto udp'."""
    args = (rule_text or "").split()
    if not args:
        raise RuntimeError("Rule is empty")
    # Whitelist: only single-rule verbs may pass through here. Destructive /
    # global subcommands (reset, disable, enable, default, logging,
    # delete, --force, ...) must go through their dedicated API functions.
    # A leading 'route' is permitted for forwarding rules (ufw requires it
    # for in-on/out-on rules: 'route allow in on eth1 out on eth2'); the
    # token after it still has to be one of the whitelisted verbs.
    if args[0].lower() == "route":
        if len(args) < 2:
            raise RuntimeError("Rule is empty after 'route'")
        verb = args[1].lower()
    else:
        verb = args[0].lower()
    if verb not in ("allow", "deny", "reject", "limit"):
        raise RuntimeError(
            "Unsupported rule verb %r (use allow/deny/reject/limit)" % args[0])
    for tok in args:
        if tok.startswith("-"):
            raise RuntimeError("Flag-style tokens are not allowed in firewall rules")
        if any(c in tok for c in ";|&$`!(){}<>\\\n\r"):
            raise RuntimeError("Invalid character in firewall rule")
    _fw_guard_run(lambda cur: _host._fw_guard.proposed_add(cur, args)[0], client_ip,
                  "add " + " ".join(args))
    _host._ufw(args)
    return build_firewall()


def delete_firewall_rule(spec, client_ip=""):
    """Delete a ufw rule by its CONTENT, not its number.

    2026-11-09 audit: numbers in 'ufw status numbered' shift whenever any
    other component (crowdsec bouncer, tuxwall-nat, timers) touches the
    ruleset between the dashboard rendering the list and the user clicking
    delete - deleting by a stale number removes the WRONG rule. The client
    sends the rule it saw (to/action/from + its number at render time);
    we re-resolve against the CURRENT ruleset under the change lock and
    delete the rule that matches the spec. A stale number is fine (it
    just means things shifted); a stale SPEC that matches nothing is a
    clean 'already deleted' error, never a wrong-rule deletion."""
    if not isinstance(spec, dict):
        raise RuntimeError("Rule spec is incomplete")
    to = str(spec.get("to") or "").strip()
    action = str(spec.get("action") or "").strip()
    frm = str(spec.get("from") or "").strip()
    if not to or not action or not frm:
        raise RuntimeError("Rule spec is incomplete")
    with _fw_move_lock:
        proc = subprocess.run(["ufw", "status", "numbered"],
                              capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            raise RuntimeError("ufw status failed")
        found = None
        for line in proc.stdout.splitlines():
            ls = line.strip()
            m = re.match(r"^\[\s*(\d+)\]\s+(.+)$", ls)
            if not m:
                continue
            num, rest = int(m.group(1)), m.group(2)
            rm = re.match(r"^(?P<to>.+?)\s+(?P<verb>ALLOW|DENY|LIMIT|REJECT)"
                          r"(?:\s+(?P<dir>IN|OUT|FWD))?\s+(?P<from>.+)$", rest)
            if not rm:
                continue
            if (rm.group("to").strip() == to and
                    " ".join(([rm.group("verb"), rm.group("dir")]
                               if rm.group("dir") else [rm.group("verb")])).strip() == action and
                    rm.group("from").strip() == frm):
                found = num
                break  # first match: ufw CLI semantics (one rule per delete)
        if found is None:
            raise RuntimeError(
                "Rule not found in the current ruleset - it may already "
                "have been deleted. Refresh the firewall page.")
        _fw_managed_check(found, "deleted")
        _fw_guard_run(lambda cur: _host._fw_guard.proposed_delete(cur, found), client_ip,
                      "delete rule %d" % found)
        _host._ufw(["--force", "delete", str(found)])
    return build_firewall()


# --- Firewall rule reordering (ufw backend API) ----------------------------
# ufw's CLI cannot move rules (insert always appends the IPv6 half), but its
# own backend can: get_rules() returns UFWRule objects in `ufw status
# numbered` order (IPv4 list then IPv6 list), and _write_rules() +
# _reload_user_rules() persist and apply a reordered list — the same code
# path the CLI uses for every rule change. Reordering swaps two rules
# within one family list (iptables and ip6tables evaluate independently);
# when both swapped rules are dual-stack, their twins in the other family
# list are swapped as well so both rulesets stay in step.
_fw_move_lock = threading.Lock()


def _ufw_backend():
    import gettext
    import ufw.common
    import ufw.backend_iptables
    # ufw's CLI installs gettext before using the backend; imported as a
    # library that setup never runs, and any _do_checks warning or error
    # path raises NameError on '_'. Install it exactly as /usr/sbin/ufw
    # does (bound into builtins) so those paths behave normally.
    gettext.install(ufw.common.programName)
    return ufw.backend_iptables.UFWBackendIptables(dryrun=False)


def _ufw_rule_key(r):
    return (r.action, r.direction, r.forward, r.protocol, r.dport, r.sport,
            r.src, r.dst, r.interface_in, r.interface_out, r.comment)


def move_firewall_rule(number, direction, expected_spec=None, client_ip=""):
    """Swap the numbered rule with the adjacent rule in its family
    (IPv4/IPv6) list. Numbering matches `ufw status numbered`."""
    if direction not in ("up", "down"):
        raise RuntimeError("Direction must be 'up' or 'down'")
    try:
        num = int(number)
    except (TypeError, ValueError):
        raise RuntimeError("Invalid rule number")
    if num < 1:
        raise RuntimeError("Invalid rule number")

    # staleness guard (2026-11-09 audit): if the client also sends the
    # rule it SAW at this number, verify against the CURRENT numbered
    # list - the ruleset may have shifted under the UI (bouncer/timers
    # add rules). A stale number must move the RIGHT rule or refuse.
    if expected_spec:
        exp = " ".join(str(expected_spec.get(k) or "").strip()
                       for k in ("to", "action", "from"))
        proc = subprocess.run(["ufw", "status", "numbered"],
                              capture_output=True, text=True, timeout=10)
        cur = None
        for line in proc.stdout.splitlines():
            m = re.match(r"^\[\s*(\d+)\]\s+(.+)$", line.strip())
            if m and int(m.group(1)) == num:
                cur = m.group(2).strip()
                break
        if cur is None or " ".join(cur.split()) != " ".join(exp.split()):
            raise RuntimeError(
                "Ruleset changed since the page was rendered (rule %d no "
                "longer matches what you saw). Refresh the firewall page "
                "and retry." % num)

    _fw_managed_check(num, "moved")
    _fw_guard_run(lambda cur: _host._fw_guard.proposed_move(cur, num, direction), client_ip,
                  "move rule %d %s" % (num, direction))
    with _fw_move_lock:
        b = _ufw_backend()
        rules = b.get_rules()
        # Replicate ufw's app-profile dedup so numbers match the numbered
        # list exactly (app rules expand to several entries).
        flat, seen = [], {}
        for r in rules:
            if r.dapp or r.sapp:
                tupl = r.get_app_tuple()
                if tupl in seen:
                    continue
                seen[tupl] = True
            flat.append(r)
        if num > len(flat):
            raise RuntimeError("Rule %d not found" % num)
        rule = flat[num - 1]
        if rule.dapp or rule.sapp:
            raise RuntimeError(
                "Application-profile rules cannot be reordered here")

        fam = b.rules6 if rule.v6 else b.rules
        i = next((k for k, r in enumerate(fam) if r is rule), None)
        if i is None:
            raise RuntimeError("Rule not found in its family list")
        j = i - 1 if direction == "up" else i + 1
        if j < 0:
            raise RuntimeError("Rule is already at the top of its list")
        if j >= len(fam):
            raise RuntimeError("Rule is already at the bottom of its list")
        other = fam[j]
        if other.dapp or other.sapp:
            raise RuntimeError(
                "Cannot swap with an application-profile rule")

        fam[i], fam[j] = other, rule

        # Keep dual-stack rules in step: if both rules also exist in the
        # other family list, swap their twins too (only when unambiguous).
        note = ""
        other_list = b.rules if rule.v6 else b.rules6

        def _twin(entry):
            key = _ufw_rule_key(entry)
            hits = [k for k, r in enumerate(other_list)
                    if _ufw_rule_key(r) == key]
            return hits[0] if len(hits) == 1 else None

        t1, t2 = _twin(rule), _twin(other)
        if t1 is not None and t2 is not None:
            other_list[t1], other_list[t2] = other_list[t2], other_list[t1]
            note = " (twins in the other family list swapped to match)"
        else:
            note = " (single-family rules: other family untouched)"

        b._write_rules(v6=False)
        b._write_rules(v6=True)
        b._reload_user_rules()

    result = build_firewall()
    result["move"] = {"ok": True, "rule": num, "direction": direction,
                      "note": note}
    return result


_UFW_POLICIES = ("allow", "deny", "reject")
_UFW_LOG_LEVELS = ("off", "on", "low", "medium", "high", "full")


def set_firewall_enabled(enabled):
    """Enable or disable the ufw firewall."""
    _host._ufw(["--force", "enable" if enabled else "disable"])
    return build_firewall()


# --- Confirm-or-rollback for dangerous changes (2026-11-09 audit #9) -----
# A dangerous change (default policy to allow, NAT change, reset) applies
# immediately but schedules an automatic revert in 60 seconds. The user
# confirms via /api/firewall/confirm — if they can still reach the
# dashboard, one click keeps the change; if the change locked them out,
# the revert restores the previous state automatically. The same pattern
# router firmware has used for decades.
_FW_CONFIRM_LOCK = threading.Lock()
_FW_PENDING = {}  # change_id -> {"revert": callable, "expires": ts, "desc": str}


def _fw_schedule_revert(change_id, desc, revert_fn, ttl=60):
    with _FW_CONFIRM_LOCK:
        # cancel any prior pending revert of the same kind
        for k in list(_FW_PENDING):
            if _FW_PENDING[k]["desc"] == desc:
                del _FW_PENDING[k]
        _FW_PENDING[change_id] = {"revert": revert_fn, "expires": time.time() + ttl,
                                  "desc": desc, "at": time.time()}
    threading.Timer(ttl, _fw_expire, args=(change_id,)).start()


def _fw_expire(change_id):
    fn = None
    desc = ""
    with _FW_CONFIRM_LOCK:
        pending = _FW_PENDING.pop(change_id, None)
        if pending:
            fn = pending["revert"]
            desc = pending["desc"]
    if fn:
        try:
            fn()
            print("[fw] FW-CONFIRM-EXPIRED: auto-reverted '%s' (no "
                  "confirmation within 60s - the change may have locked "
                  "the admin out)" % desc, flush=True)
        except Exception as exc:
            print("[fw] FW-CONFIRM-REVERT-FAILED: %s (%s)" % (desc, exc),
                  flush=True)


def confirm_fw_change(change_id):
    """Keep a pending dangerous change — cancels its auto-revert."""
    with _FW_CONFIRM_LOCK:
        pending = _FW_PENDING.pop(change_id, None)
    if not pending:
        raise RuntimeError("No pending change to confirm (it may have "
                           "already auto-reverted — check the firewall)")
    remaining = max(0, int(pending["expires"] - time.time()))
    return {"ok": True, "confirmed": pending["desc"], "was_remaining_s": remaining}


def set_firewall_default(direction, policy, client_ip=""):
    """Set a default policy: `ufw default <policy> <direction>`.

    Setting incoming/routed to allow/accept is the classic lockout-
    yourself move, so those go through the confirm window: applied now,
    auto-reverted in 60s unless confirmed."""
    direction = (direction or "").lower()
    policy = (policy or "").lower()
    if direction not in ("incoming", "outgoing", "routed"):
        raise RuntimeError("Invalid direction (incoming/outgoing/routed)")
    if policy not in _UFW_POLICIES:
        raise RuntimeError("Invalid policy (allow/deny/reject)")
    _fw_guard_run(lambda cur: _host._fw_guard.proposed_default(cur, direction, policy), client_ip,
                  "default %s %s" % (policy, direction))

    dangerous = direction in ("incoming", "routed") and policy in ("allow", "accept")
    if dangerous:
        prev = build_firewall().get("defaults", {}).get(direction, "deny")
        def revert():
            _host._ufw(["default", prev, direction])
        change_id = "fwdefault:%s:%s" % (direction, policy)
        _fw_schedule_revert(change_id, "default %s -> %s" % (direction, policy), revert)
    _host._ufw(["default", policy, direction])
    result = build_firewall()
    if dangerous:
        result["needs_confirmation"] = change_id
        result["confirm_within_s"] = 60
    return result


def set_firewall_logging(level):
    """Set ufw log level: off/on/low/medium/high/full."""
    level = (level or "").lower()
    if level not in _UFW_LOG_LEVELS:
        raise RuntimeError("Invalid logging level")
    _host._ufw(["logging", level])
    return build_firewall()


FW_BASELINE_DIR = "/etc/tuxwall/fw-baseline"


def save_firewall_baseline():
    """Snapshot the live iptables/ip6tables rulesets (filter/nat/mangle/raw)
    plus ufw status into /etc/tuxwall/fw-baseline/."""
    os.makedirs(FW_BASELINE_DIR, exist_ok=True)
    saved = {}
    for family, tool in (("iptables", "iptables-save"), ("ip6tables", "ip6tables-save")):
        proc = subprocess.run(
            [tool], capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"{tool} failed: {(proc.stderr or '').strip()}")
        path = os.path.join(FW_BASELINE_DIR, f"{family}.rules")
        with open(path, "w") as f:
            f.write(proc.stdout)
        saved[family] = path
    ufw_proc = subprocess.run(
        ["ufw", "status", "verbose"], capture_output=True, text=True, timeout=30,
    )
    with open(os.path.join(FW_BASELINE_DIR, "ufw-status.txt"), "w") as f:
        f.write(ufw_proc.stdout)
    return {"ok": True, "baseline": saved}


def _norm_ruleset(text):
    """Normalize a ruleset dump for comparison: drop comment lines and
    zero out packet/byte counters."""
    lines = []
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        lines.append(re.sub(r"\[\d+:\d+\]", "[0:0]", line))
    return lines


def restore_firewall_baseline():
    """Atomically restore all IPv4/IPv6 tables from the saved baseline
    using iptables-restore/ip6tables-restore, then verify the live ruleset
    matches the baseline."""
    paths = {
        "iptables": os.path.join(FW_BASELINE_DIR, "iptables.rules"),
        "ip6tables": os.path.join(FW_BASELINE_DIR, "ip6tables.rules"),
    }
    missing = [p for p in paths.values() if not os.path.isfile(p)]
    if missing:
        raise RuntimeError("Baseline not found — save a baseline first")
    for tool, path in (("iptables-restore", paths["iptables"]),
                       ("ip6tables-restore", paths["ip6tables"])):
        proc = subprocess.run(
            [tool, "--wait", "5", path],
            capture_output=True, text=True, timeout=120,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"{tool} failed: {(proc.stderr or '').strip()}")
    verified = True
    for family, tool in (("iptables", "iptables-save"),
                         ("ip6tables", "ip6tables-save")):
        live = subprocess.run(
            [tool], capture_output=True, text=True, timeout=30,
        )
        with open(paths[family]) as f:
            if _norm_ruleset(live.stdout) != _norm_ruleset(f.read()):
                verified = False
    return {"ok": True, "restored": paths, "verified": verified}


# --- Firewall guard + snapshot history (fw_guard.py / fw_snap.py) ----------
# Every mutating firewall endpoint asks the guard first: managed rules
# (honeypot, canary, policy, WireGuard, NAT, ...) can't be deleted or moved
# from the Rules tab, and a change that adds a new critical/high invariant
# violation (lockout, WAN management port, default allow, missing deception
# or containment rules) is refused. An automatic snapshot is taken first.
class _FwRefused(Exception):
    def __init__(self, status, payload):
        Exception.__init__(self, payload.get("error", "refused"))
        self.status = status
        self.payload = payload


def _fw_ctx(client_ip="", raw=True):
    return _host._fw_guard.Ctx(client_ip=client_ip, raw=raw)


def _fw_guard_run(propose, client_ip, what):
    """Run the guard for a proposed change; raise _FwRefused when it blocks.
    A crash inside the guard is logged and does not block (fail-open) - the
    managed-rule lock is checked separately and fails closed."""
    if _host._fw_guard is None:
        return None
    try:
        ctx = _fw_ctx(client_ip)
        cur = _host._fw_guard.load_ruleset(ctx)
        prop = propose(cur)
        res = _host._fw_guard.check(cur, prop, ctx)
    except _FwRefused:
        raise
    except Exception as exc:
        print("[fw] guard error (%s): %r" % (what, exc), flush=True)
        return {"ok": True, "guard_error": str(exc)}
    if not res["ok"]:
        print("[fw] FW-GUARD-REFUSED %s: %s" % (what, res["summary"]), flush=True)
        raise _FwRefused(409, {"ok": False, "error": res["summary"], "guard": res})
    return res


def _fw_managed_check(number, verb):
    """403 when the numbered rule is managed by a TuxWall component."""
    if _host._fw_guard is None:
        return
    try:
        ctx = _fw_ctx(raw=False)
        rule = _host._fw_guard.rule_by_number(_host._fw_guard.load_ruleset(ctx), number)
    except Exception as exc:
        raise _FwRefused(503, {"ok": False, "error": "Firewall guard unavailable: %s" % exc})
    if rule is None:
        return
    c = _host._fw_guard.classify_rule(rule, ctx)
    if c["managed"]:
        raise _FwRefused(403, {"ok": False, "managed": True, "owner": c["owner"],
                               "owner_label": c["label"],
                               "error": _host._fw_guard.managed_refusal(c, verb)})


def _fw_annotate_rules(rules):
    """Attach owner/managed/group to the build_firewall() rows (by number)."""
    if _host._fw_guard is None:
        return
    try:
        ctx = _fw_ctx(raw=False)
        numbered = _host._fw_guard.numbered(_host._fw_guard.load_ruleset(ctx))
    except Exception as exc:
        print("[fw] classify failed: %r" % exc, flush=True)
        return
    for row in rules:
        n = row.get("number")
        if not n or n > len(numbered):
            continue
        r = numbered[n - 1]
        port = (row.get("port") or "").split("/")[0]
        if r["dport"] != "any" and port and port != r["dport"]:
            continue  # numbering drifted; leave the row unclassified
        c = _host._fw_guard.classify_rule(r, ctx)
        row.update({"owner": c["owner"], "managed": c["managed"], "owner_label": c["label"],
                    "owner_reason": c["reason"], "group": c["group"]})


def _fw_autosnap(reason, identity=None):
    if _host._fw_snap is None:
        return None
    try:
        return _host._fw_snap.create(_fw_ctx(raw=False), kind="auto", reason=reason,
                               who=(identity or {}).get("username", ""),
                               version=_host.TUXWALL_VERSION, dedupe=True)
    except Exception as exc:
        print("[fw] auto snapshot failed (%s): %r" % (reason, exc), flush=True)
        return None


def _fw_reapply_owned():
    """Owned raw rules from their CURRENT configs, after a ufw reload. The
    CrowdSec chain is left to the bouncer; ufw-file rules (honeypot, canary,
    policy, ...) were merged into the restored files by fw_snap."""
    hooks = []
    if os.path.exists("/etc/wireguard/wg0.conf"):
        hooks.append(("WireGuard routing", _host._wgm.ensure_wg_routing))
    hooks.append(("Port forwards / DMZ", _host._restore_nat_on_boot))
    if os.path.exists("/usr/local/sbin/tuxwall-nat-ensure"):
        hooks.append(("NAT (tuxwall-nat-ensure)", lambda: subprocess.run(
            ["/usr/local/sbin/tuxwall-nat-ensure"], capture_output=True, timeout=30)))
    try:
        with open(_host._tw.TRIPWIRE_STATE) as f:
            tripped = bool(json.load(f).get("tripped"))
    except Exception:
        tripped = False
    if tripped:
        hooks.append(("Tripwire lockdown", lambda: subprocess.run(
            ["/usr/local/sbin/tuxwall-tripwire", "enforce"], capture_output=True, timeout=30)))
    return hooks


def _fw_snap_schedule(change_id, desc, revert_fn, ttl):
    _fw_schedule_revert(change_id, desc, revert_fn, ttl)


def fw_snapshot_get(path, identity, client_ip=""):
    """GET /api/firewall/snapshots[/<id>/diff|/<id>/download|/<id>/plan]."""
    if _host._fw_snap is None:
        return 503, {"ok": False, "error": "Snapshot module unavailable"}
    ctx = _fw_ctx(client_ip)
    parts = path.rstrip("/").split("/")[4:]  # after /api/firewall/snapshots
    try:
        if not parts:
            return 200, _host._fw_snap.listing(ctx)
        if parts[0] == "legacy" and len(parts) == 2 and parts[1] == "plan":
            p = _host._fw_snap.legacy_restore_plan(ctx)
            p.pop("files", None)
            return 200, p
        if len(parts) == 2 and parts[1] == "diff":
            return 200, _host._fw_snap.diff(ctx, parts[0])
        if len(parts) == 2 and parts[1] == "plan":
            return 200, _host._fw_snap._public(_host._fw_snap.plan_restore(ctx, parts[0]))
        if len(parts) == 2 and parts[1] == "download":
            data, name = _host._fw_snap.download(ctx, parts[0])
            return 200, ("__bytes__", data, name)
        return 404, {"ok": False, "error": "Unknown snapshot endpoint"}
    except _host._fw_snap.Refused as exc:
        return exc.status, exc.payload


def fw_snapshot_post(path, body, identity, client_ip=""):
    """POST /api/firewall/snapshots (create), /upload, /import-legacy,
    /<id>/restore {dry_run}, /<id>/delete."""
    if _host._fw_snap is None:
        return 503, {"ok": False, "error": "Snapshot module unavailable"}
    who = (identity or {}).get("username", "")
    ctx = _fw_ctx(client_ip)
    parts = path.rstrip("/").split("/")[4:]
    try:
        if not parts:
            m = _host._fw_snap.create(ctx, note=str(body.get("note") or "")[:200], kind="manual",
                                who=who, version=_host.TUXWALL_VERSION)
            return 200, {"ok": True, "snapshot": m}
        if parts == ["upload"]:
            return 200, _host._fw_snap.upload(ctx, body.get("data") or "", note=str(body.get("note") or "")[:200],
                                        who=who, version=_host.TUXWALL_VERSION)
        if parts == ["import-legacy"]:
            return 200, _host._fw_snap.import_legacy(ctx, who=who, version=_host.TUXWALL_VERSION)
        if len(parts) == 2 and parts[1] == "delete":
            return 200, _host._fw_snap.delete(ctx, parts[0])
        if len(parts) == 2 and parts[1] == "restore":
            if body.get("dry_run", True):
                return 200, dict(_host._fw_snap._public(_host._fw_snap.plan_restore(ctx, parts[0])), dry_run=True)
            with _fw_move_lock:
                res = _host._fw_snap.restore(ctx, parts[0], who=who, version=_host.TUXWALL_VERSION,
                                       reapply=_fw_reapply_owned(), schedule=_fw_snap_schedule)
            print("[fw] FW-SNAPSHOT-RESTORE %s by %s (confirm id %s)" % (
                parts[0], who, res.get("needs_confirmation")), flush=True)
            return 200, res
        return 404, {"ok": False, "error": "Unknown snapshot endpoint"}
    except _host._fw_snap.Refused as exc:
        return exc.status, exc.payload


def fw_legacy_restore(identity, client_ip=""):
    """The old 'Restore baseline' button. Never a raw restore of all tables:
    with snapshot history present it points there; otherwise the legacy raw
    baseline is restored (user chains only, confirm-or-revert) only if the
    guard finds no managed rule it would roll back."""
    if _host._fw_snap is None:
        return 503, {"ok": False, "error": "Snapshot module unavailable"}
    ctx = _fw_ctx(client_ip)
    snaps = [m for m in _host._fw_snap.list_snaps(ctx) if m.get("restorable", True)]
    if snaps:
        return 409, {"ok": False, "use_snapshots": True, "latest": snaps[0],
                     "error": "Restores now go through Firewall → Settings → Snapshots (preview, guard, "
                              "60 s confirm). The legacy raw baseline is no longer restored directly."}
    try:
        return 200, _host._fw_snap.legacy_restore(ctx, who=(identity or {}).get("username", ""),
                                            version=_host.TUXWALL_VERSION, schedule=_fw_snap_schedule)
    except _host._fw_snap.Refused as exc:
        return exc.status, exc.payload


def fw_managed_view(client_ip=""):
    if _host._fw_guard is None:
        return 503, {"ok": False, "error": "Guard module unavailable"}
    ctx = _fw_ctx(client_ip)
    return 200, _host._fw_guard.summary(_host._fw_guard.load_ruleset(ctx), ctx)


# --- Findings, suggestions, hit counters, guarded edit/toggle (fw_lint, fw_edit,
# fw_hits). Everything here is read-only except /api/firewall/apply, which goes
# through the guard, an auto snapshot and the 60 s confirm-or-revert window.
_FW_LINT_CACHE = {}
_FW_LINT_LOCK = threading.Lock()


def _fw_ufw_log_tail(limit=1048576):
    try:
        with open("/var/log/ufw.log", "r", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - limit))
            return f.read()
    except OSError:
        return ""


def fw_findings_view(kind, client_ip=""):
    """GET /api/firewall/findings | /api/firewall/suggestions (cached 15 s)."""
    if _host._fw_lint is None or _host._fw_guard is None:
        return 503, {"ok": False, "error": "Findings module unavailable"}
    key = (kind, client_ip)
    with _FW_LINT_LOCK:
        hit = _FW_LINT_CACHE.get(key)
        if hit and time.time() - hit[0] < 15:
            return 200, hit[1]
    ctx = _fw_ctx(client_ip)
    rs = _host._fw_guard.load_ruleset(ctx)
    if kind == "findings":
        hits = _host._fw_hits.state_by_key(ctx, rs) if _host._fw_hits else None
        items = _host._fw_lint.findings(rs, ctx, hits=hits)
        counts = {s: 0 for s in _host._fw_guard.SEVERITIES}
        for f in items:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        res = {"ok": True, "findings": items, "counts": counts, "generated": int(time.time())}
    else:
        res = {"ok": True, "suggestions": _host._fw_lint.suggestions(rs, ctx, _fw_ufw_log_tail()),
               "generated": int(time.time())}
    with _FW_LINT_LOCK:
        _FW_LINT_CACHE[key] = (time.time(), res)
    return 200, res


def fw_hits_view():
    if _host._fw_hits is None or _host._fw_guard is None:
        return 503, {"ok": False, "error": "Hit counters unavailable"}
    ctx = _fw_ctx(raw=False)
    rs = _host._fw_guard.load_ruleset(ctx, raw={})
    res = _host._fw_hits.view(ctx, rs)
    rules = _host._fw_guard.numbered(rs)
    for row in res["rules"]:
        r = rules[row["number"] - 1]
        row["text"] = r["text"]
        if _host._fw_edit is not None:
            row["plain"] = _host._fw_edit.plain(r, ctx)
    return 200, res


def fw_disabled_view():
    if _host._fw_edit is None:
        return 503, {"ok": False, "error": "Edit module unavailable"}
    ctx = _fw_ctx(raw=False)
    out = []
    for r in _host._fw_edit.load_disabled(ctx):
        p = _host._fw_guard.parse_tuple(r["tuple"], r["family"])
        out.append({"id": r["id"], "group": r.get("group"), "family": r["family"], "text": p["text"],
                    "plain": _host._fw_edit.plain(p, ctx), "comment": p["comment"],
                    "disabled_at": r.get("disabled_at"), "who": r.get("who", "")})
    return 200, {"ok": True, "rules": out}


def _fw_propose(ctx, rs, q, who=""):
    """(proposed ruleset, info, side files) for an edit-flow request."""
    op = str(q.get("op") or "")
    num = q.get("number")
    expect = q.get("expect") or None
    side = {}
    if op == "edit":
        prop, info = _host._fw_edit.propose_edit(rs, ctx, num, str(q.get("rule") or ""), expect)
    elif op == "insert":
        prop, info = _host._fw_edit.propose_insert(rs, ctx, str(q.get("rule") or ""), q.get("before") or None)
    elif op == "move":
        prop, info = _host._fw_edit.propose_move_to(rs, ctx, num, q.get("to"), expect)
    elif op == "disable":
        prop, info = _host._fw_edit.propose_disable(rs, ctx, num, expect, who=who)
        side[_host._fw_edit.DISABLED_FILE] = _host._fw_edit.disabled_text(_host._fw_edit.load_disabled(ctx) + info["records"])
    elif op == "enable":
        prop, info = _host._fw_edit.propose_enable(rs, ctx, str(q.get("id") or ""))
        side[_host._fw_edit.DISABLED_FILE] = _host._fw_edit.disabled_text(info["remaining"])
    else:
        raise _host._fw_edit.EditError(400, "Unknown operation %r" % op)
    return prop, info, side


def _fw_honeypot_plan(ctx, rs, port):
    """Guard view of adding a WAN honeypot port (preview for suggestions)."""
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise _host._fw_edit.EditError(400, "Invalid port")
    prop, info = _host._fw_edit.propose_insert(
        rs, ctx, "allow in on %s to any port %d proto tcp comment %s" % (ctx.wan, port, _host._fw_guard.HONEYPOT_TAG))
    d = _host._fw_edit.describe(rs, prop, info, ctx)
    probs = _fw_honeypot_port_problems(ctx, [port])
    if probs:
        d["guard"]["ok"] = False
        d["guard"]["summary"] = "Refused: " + "; ".join(probs)
    d["op"] = "honeypot-add"
    d["ports"] = sorted(set(ctx.honeypot["ports"]) | {port})
    d["actions"] = ["auto snapshot", "honeypot config: ports %s" % d["ports"],
                    "the honeypot binds %d on the WAN and opens it with a tagged ufw rule" % port]
    return d


def _fw_honeypot_port_problems(ctx, ports):
    out = []
    canary = set(_host._fw_guard.CANARY_PORTS)
    for p in ports:
        if p in _host._fw_guard.MGMT_PORTS:
            out.append("%d is a management port" % p)
        if p in canary:
            out.append("%d belongs to the canary" % p)
        for l in ctx.listeners:
            if l["port"] == p and l["proto"].startswith("tcp") and l["addr"] in ("0.0.0.0", "::", "*"):
                out.append("%s already listens on %d" % (l["proc"] or "a service", p))
        for pf in ctx.portforwards:
            if str(pf.get("ext_port")) == str(p) and pf.get("enabled", True):
                out.append("%d is a port forward" % p)
    return out


def fw_plan_view(q, client_ip=""):
    """GET /api/firewall/plan?op=edit|insert|move|disable|enable|honeypot-add (dry run)."""
    if _host._fw_edit is None or _host._fw_guard is None:
        return 503, {"ok": False, "error": "Edit module unavailable"}
    ctx = _fw_ctx(client_ip)
    rs = _host._fw_guard.load_ruleset(ctx)
    try:
        if q.get("op") == "honeypot-add":
            return 200, _fw_honeypot_plan(ctx, rs, q.get("port"))
        prop, info, _side = _fw_propose(ctx, rs, q)
        d = _host._fw_edit.describe(rs, prop, info, ctx)
        d["dry_run"] = True
        return 200, d
    except _host._fw_edit.EditError as exc:
        return exc.status, exc.payload


def fw_apply(body, identity, client_ip=""):
    """POST /api/firewall/apply: the guarded, confirm-or-revert edit flow."""
    if _host._fw_edit is None or _host._fw_guard is None or _host._fw_snap is None:
        return 503, {"ok": False, "error": "Edit module unavailable"}
    who = (identity or {}).get("username", "")
    ctx = _fw_ctx(client_ip)
    try:
        if body.get("op") == "honeypot-add":
            rs = _host._fw_guard.load_ruleset(ctx)
            plan = _fw_honeypot_plan(ctx, rs, body.get("port"))
            if not plan["guard"]["ok"]:
                return 409, {"ok": False, "error": plan["guard"]["summary"], "guard": plan["guard"]}
            _fw_autosnap("honeypot add port %s" % body.get("port"), identity)
            res = _host._dec.set_honeypot_conf({"ports": plan["ports"]})
            return (200 if res.get("ok") else 409), res
        with _fw_move_lock:
            rs = _host._fw_guard.load_ruleset(ctx)
            prop, info, side = _fw_propose(ctx, rs, body, who=who)
            desc = "%s %s" % (info["op"], body.get("number") or body.get("id") or body.get("rule") or "")
            res = _host._fw_snap.apply_files(ctx, rs, prop, desc.strip(), who=who, version=_host.TUXWALL_VERSION,
                                       reapply=_fw_reapply_owned(), schedule=_fw_snap_schedule, side=side)
        with _FW_LINT_LOCK:
            _FW_LINT_CACHE.clear()
        print("[fw] FW-EDIT %s by %s (confirm id %s)" % (desc, who, res.get("needs_confirmation")), flush=True)
        res["plan"] = _host._fw_edit.describe(rs, prop, info, ctx)
        return 200, res
    except _host._fw_edit.EditError as exc:
        return exc.status, exc.payload
    except _host._fw_snap.Refused as exc:
        return exc.status, exc.payload


def _fw_hits_loop():
    time.sleep(90)
    warned = False
    while True:
        try:
            ctx = _fw_ctx(raw=False)
            rec, _mapped = _host._fw_hits.sample(ctx)
            _host._fw_hits.record(ctx, rec)
        except Exception as exc:
            if not warned:
                print("[fw] hit counter sample failed: %r" % exc, flush=True)
                warned = True
        time.sleep(_host._fw_hits.INTERVAL)


def _fw_nat_guard(what, body, identity):
    """Port forwards / DMZ: auto snapshot; a forward may not use a deception
    (honeypot/canary) or management port on the WAN."""
    if _host._fw_guard is None:
        return
    if what in ("portforward/add", "portforward/toggle"):
        port = body.get("ext_port")
        if what == "portforward/toggle":
            rid = str(body.get("id") or "")
            r = next((x for x in _host._load_pf() if x.get("id") == rid), None)
            port = r.get("ext_port") if r and not r.get("enabled") else None
        try:
            port = int(port) if port is not None else None
        except (TypeError, ValueError):
            port = None
        if port is not None:
            try:
                ctx = _fw_ctx(raw=False)
                dp = _host._fw_guard.deception_ports(_host._fw_guard.load_ruleset(ctx, raw={}), ctx)
            except Exception as exc:
                print("[fw] nat guard error: %r" % exc, flush=True)
                dp = {}
            hit = [k for k in dp if k.split("/")[0] == str(port)]
            if hit:
                raise _FwRefused(409, {"ok": False, "error": "Refused by the firewall guard: WAN port %d is a "
                                       "%s decoy port (%s). Pick another external port." % (
                                           port, dp[hit[0]], ", ".join(hit))})
            if port in (8008, 4096, 8744):
                raise _FwRefused(409, {"ok": False, "error": "Refused by the firewall guard: port %d is a "
                                       "TuxWall management port." % port})
    _fw_autosnap(what, identity)


def start_fw_hits_sampler():
    if _host._fw_hits is not None and _host._fw_guard is not None:
        threading.Thread(target=_fw_hits_loop, name="fw-hits", daemon=True).start()
