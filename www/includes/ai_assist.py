"""The AI assistant: the LLM settings (llm.json) and model list, the security
facts and router context it is given, the AI chat and the AI threat summary.
Moved out of api_server.py unchanged (3.6.0 split): api_server.py serves the
/api/security/ai-* and /api/ai routes.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__).
"""
import json
import os
import re
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request

_host = None


def bind(host):
    global _host
    _host = host


# --- AI threat summary ------------------------------------------------------
LLM_CONF_PATH = "/etc/tuxwall/llm.json"
LLM_TIMEOUT = 45
LLM_MODELS_TIMEOUT = 15


def _llm_is_local(conf):
    base_host = conf["base_url"].split("/", 3)[2].split(":")[0] if "://" in conf["base_url"] else ""
    return base_host in ("localhost", "127.0.0.1", "::1")


def _llm_is_anthropic(conf):
    return "anthropic.com" in conf.get("base_url", "")


def _llm_headers(conf):
    headers = {"Content-Type": "application/json"}
    if conf["api_key"]:
        if _llm_is_anthropic(conf):
            headers["x-api-key"] = conf["api_key"]
            headers["anthropic-version"] = "2023-06-01"
        else:
            headers["Authorization"] = "Bearer " + conf["api_key"]
    return headers


def llm_model_list():
    conf = load_llm_conf()
    if not conf["api_key"] and not _llm_is_local(conf):
        return {"ok": False, "error": "not_configured"}
    try:
        req = urllib.request.Request(conf["base_url"] + "/models", method="GET")
        with urllib.request.urlopen(req, timeout=LLM_MODELS_TIMEOUT) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
        seen, models = set(), []
        for m in parsed.get("data") or []:
            mid = str(m.get("id") or "")
            if not mid:
                continue
            key = mid[:-7] if mid.endswith(":latest") else mid
            if key in seen:
                continue
            seen.add(key)
            models.append(key)
        models.sort()
        return {"ok": True, "models": models, "configured": conf["model"]}
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        return {"ok": False, "error": "api_error", "detail": "HTTP {}: {}".format(exc.code, detail),
                "configured": conf["model"]}
    except Exception as exc:
        return {"ok": False, "error": "api_error", "detail": str(exc),
                "configured": conf["model"]}


def load_llm_conf():
    conf = {
        "api_key": (os.environ.get("TUXWALL_LLM_API_KEY")
                    or os.environ.get("OPENAI_API_KEY") or ""),
        "base_url": os.environ.get("TUXWALL_LLM_BASE_URL") or "https://api.openai.com/v1",
        "model": os.environ.get("TUXWALL_LLM_MODEL") or "qwen2.5:14b",
    }
    try:
        with open(LLM_CONF_PATH, "r") as f:
            data = json.load(f)
        if isinstance(data, dict):
            conf["api_key"] = conf["api_key"] or str(data.get("api_key") or "")
            conf["base_url"] = str(data.get("base_url") or conf["base_url"])
            conf["model"] = str(data.get("model") or conf["model"])
    except (OSError, ValueError):
        pass
    conf["base_url"] = conf["base_url"].rstrip("/")
    return conf


def get_llm_conf():
    conf = load_llm_conf()
    key = conf["api_key"]
    masked = (key[:4] + "****" + key[-4:]) if len(key) > 8 else ("****" if key else "")
    return {"ok": True, "api_key_masked": masked, "base_url": conf["base_url"], "model": conf["model"]}


def save_llm_conf(body):
    base_url = (body.get("base_url") or "").strip().rstrip("/")
    api_key = (body.get("api_key") or "").strip()
    model = (body.get("model") or "").strip()
    if not base_url:
        raise ValueError("Base URL is required")
    if not model:
        raise ValueError("Model is required")
    data = {"base_url": base_url, "model": model}
    if api_key:
        data["api_key"] = api_key
    else:
        existing = load_llm_conf()
        data["api_key"] = existing["api_key"]
    bak = LLM_CONF_PATH + ".bak-" + time.strftime("%Y%m%d%H%M%S")
    try:
        if os.path.exists(LLM_CONF_PATH):
            shutil.copy2(LLM_CONF_PATH, bak)
    except OSError:
        pass
    os.makedirs(os.path.dirname(LLM_CONF_PATH), exist_ok=True)
    with open(LLM_CONF_PATH, "w") as f:
        json.dump(data, f, indent=2)
    # the file AND its backup hold the API key: never world-readable
    # (2026-11-09 audit: direct-write path created them 0644)
    os.chmod(LLM_CONF_PATH, 0o600)
    if os.path.exists(bak):
        os.chmod(bak, 0o600)
    return {"ok": True, "backup": bak if os.path.exists(bak) else None}


def _collect_security_facts():
    facts = {}
    try:
        snap = _host._sec.get_security_monitor().snapshot()
        facts["stats"] = snap.get("stats", {})
        facts["top_attackers"] = [
            {"ip": i["ip"], "hits": i["count"], "top_port": i.get("port"),
             "country": i.get("country"), "city": i.get("city")}
            for i in (snap.get("by_ip") or [])[:10]
        ]
        facts["recent_events"] = [
            {"src": e["src"], "port": e["port"], "country": e.get("country"),
             "ago_s": round(max(0, time.time() - e["ts"]))}
            for e in (snap.get("events") or [])[:15]
        ]
    except Exception:
        pass
    try:
        cs = _host._crowd.build_crowdsec()
        if cs.get("ok"):
            facts["crowdsec"] = {
                "active_count": cs.get("active_count"),
                "bans_count": cs.get("bans_count"),
                "active_decisions": [
                    {"ip": d["ip"], "scenario": d["scenario"], "type": d["type"],
                     "until": d.get("until")}
                    for d in cs.get("decisions", [])[:10]
                ],
            }
    except Exception:
        pass
    try:
        bans = _host._dnsf.load_bans()
        facts["dashboard_bans"] = [
            {"ip": b["ip"], "hostname": b.get("hostname", ""),
             "added": time.strftime("%Y-%m-%d %H:%M", time.localtime(b["added_at"]))}
            for b in bans[:10]
        ]
    except Exception:
        pass
    try:
        sur = _host._ids.build_suricata()
        if sur.get("ok") and sur.get("enabled"):
            facts["suricata"] = {
                "alerts_24h": sur.get("count_24h"),
                "top_alerts": [
                    {"signature": t["sig"], "severity": t["severity"],
                     "category": t["category"], "count": t["count"]}
                    for t in (sur.get("top") or [])
                ],
            }
    except Exception:
        pass
    return facts


def _clean_ufw_command(cmd):
    cmd = re.sub(
        r"\bport (\d{1,5})/(tcp|udp)\b",
        lambda m: "port {} proto {}".format(m.group(1), m.group(2).lower()),
        cmd, flags=re.I,
    )
    cmd = re.sub(r"\b(\d{1,3}(?:\.\d{1,3}){3})/32\b", r"\1", cmd)
    return " ".join(cmd.split())


def _split_summary(content):
    """Extract runnable commands from the model output and keep the prose.

    The model is unreliable about placing commands in a 'Commands:' section,
    so any line that looks like a ufw/cscli/nft/iptables command is pulled out
    here, normalized to valid syntax, and deduplicated.
    """
    prose, commands = [], []
    for line in content.splitlines():
        t = line.strip()
        if not t:
            continue
        candidate = re.sub(r"^[\s\-*\u2022\d.)]+", "", t)
        if re.match(r"^(?:sudo\s+)?(?:ufw|cscli|nft|iptables)\b", candidate, re.I):
            cleaned = _clean_ufw_command(candidate)
            if not cleaned or re.search(r"\bdeny from any\b", cleaned, re.I):
                continue
            if cleaned not in commands:
                commands.append(cleaned)
            continue
        if re.fullmatch(r"[*_#\s]*commands?:?[*_#\s]*", t, re.I):
            continue
        prose.append(t)
    return "\n".join(prose).strip(), commands


def _llm_chat(conf, messages):
    body = {
        "model": conf["model"],
        "messages": messages,
        "temperature": 0.3,
        "max_tokens": 700,
    }
    req = urllib.request.Request(
        conf["base_url"] + "/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers=_llm_headers(conf),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=LLM_TIMEOUT) as resp:
        parsed = json.loads(resp.read().decode("utf-8"))
    content = (((parsed.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
    if not content:
        raise RuntimeError("empty model response")
    return content


def _limit_summary(prose):
    """Cap the number of finding bullets and keep the top action.

    Bullets are lines matching the '<attack type> | severity | <action>'
    format the model is told to use. Anything after the cap is dropped; the
    'Top action:' line is always kept.
    """
    lines = [l.strip() for l in prose.splitlines() if l.strip()]
    bullets, top, heading, seen_bullet, dropped = [], [], [], False, 0
    for l in lines:
        if re.search(r"\|\s*(HIGH|MEDIUM|LOW)\s*\|", l, re.I):
            seen_bullet = True
            if len(bullets) < 5:
                if not re.match(r"^[-*\u2022]", l):
                    l = "- " + l
                bullets.append(l)
            else:
                dropped += 1
        elif re.match(r"^top action:", l, re.I):
            top.append(l)
        elif not seen_bullet:
            heading.append(l)
    if dropped:
        bullets.append(f"- ({dropped} further finding(s) omitted \u2014 see map and top attackers)")
    return "\n".join(heading + bullets + top).strip()


def collect_ai_context():
    """Snapshot real system state to inject into the AI prompt."""
    sections = []

    # Firewall rules
    try:
        fw = _host._fw.build_firewall()
        if fw.get("ok"):
            rules = fw.get("rules") or []
            defaults = fw.get("defaults") or {}
            lines = ["=== FIREWALL (UFW) ===",
                     "Status: " + fw.get("status", "unknown"),
                     "Default incoming: " + defaults.get("incoming", "?"),
                     "Default outgoing: " + defaults.get("outgoing", "?"),
                     "Rules:"]
            for r in rules[:30]:
                lines.append(f"  [{r.get('number')}] {r.get('action','?')} {r.get('to','?')} from {r.get('from','any')}")
            sections.append("\n".join(lines))
    except Exception as e:
        sections.append(f"=== FIREWALL ===\nUnavailable: {e}")

    # DHCP leases
    try:
        leases = _host.build_leases()
        active = [l for l in (leases.get("leases") or []) if l.get("state") != 2]
        lines = [f"=== DHCP CLIENTS ({len(active)} active) ==="]
        for l in active[:20]:
            lines.append(f"  {l.get('ip','?'):16} {(l.get('hostname') or '(no hostname)'):30} {l.get('mac',''):18} {l.get('vendor','')}")
        sections.append("\n".join(lines))
    except Exception as e:
        sections.append(f"=== DHCP CLIENTS ===\nUnavailable: {e}")

    # DNS settings
    try:
        dns = _host.build_dns()
        if dns.get("ok"):
            lines = ["=== DNS (Unbound) ==="]
            totals = dns.get("totals") or {}
            lines.append(f"Queries: {totals.get('queries',0)}  NXDOMAIN(blocked): {totals.get('nxdomain',0)}  "
                         f"hit-rate: {totals.get('hitrate',0):.1%}  uptime: {dns.get('uptime',0)}s")
            qtypes = dns.get("qtypes") or []
            if qtypes:
                lines.append("Top qtypes: " + ", ".join(f"{q.get('label')}:{q.get('count')}" for q in qtypes[:5]))
            sections.append("\n".join(lines))
    except Exception as e:
        sections.append(f"=== DNS ===\nUnavailable: {e}")

    # System services
    try:
        svcs = _host.list_system_services()
        lines = ["=== SERVICES ==="]
        for s in (svcs.get("services") or [])[:15]:
            lines.append(f"  {s.get('unit',''):30} {s.get('active','?'):10} {s.get('sub','')}")
        sections.append("\n".join(lines))
    except Exception as e:
        sections.append(f"=== SERVICES ===\nUnavailable: {e}")

    # System stats
    try:
        st = _host.build_status()
        if st.get("ok"):
            load = st.get("load") or [0, 0, 0]
            svc_states = st.get("services") or {}
            down = sorted(k for k, v in svc_states.items() if not v)
            lines = ["=== SYSTEM ===",
                     f"Hostname: {st.get('hostname','')}",
                     f"Time: {st.get('time','')}",
                     f"Load: {' / '.join(f'{x:.2f}' for x in load[:3])}",
                     "Services down: " + (", ".join(down) if down else "none")]
            sections.append("\n".join(lines))
    except Exception as e:
        sections.append(f"=== SYSTEM ===\nUnavailable: {e}")

    # Local DNS domains (managed overrides + discovered unbound records)
    try:
        doms = _host.build_domains()
        all_doms = doms.get("domains") or []
        managed = [d for d in all_doms if d.get("managed")]
        discovered = [d for d in all_doms if not d.get("managed")]
        sections.append(f"=== DNS DOMAINS ===\nManaged: {len(managed)}  Discovered: {len(discovered)}")
        if managed[:10]:
            sections[-1] += "\nManaged: " + ", ".join(d.get("domain","") for d in managed[:10])
    except Exception as e:
        sections.append(f"=== DNS DOMAINS ===\nUnavailable: {e}")

    # Security / bans
    try:
        bans = _host._dnsf.load_bans()
        lines = [f"=== ACTIVE BANS ({len(bans)}) ==="]
        for b in bans[:10]:
            lines.append(f"  {b.get('ip',''):18} {b.get('hostname','')}")
        sections.append("\n".join(lines))
    except Exception as e:
        sections.append(f"=== ACTIVE BANS ===\nUnavailable: {e}")

    # Top attackers
    try:
        snap = _host._sec.get_security_monitor().snapshot()
        attackers = (snap.get("by_ip") or [])[:8]
        if attackers:
            lines = ["=== TOP ATTACKERS (last window) ==="]
            for a in attackers:
                lines.append(f"  {a.get('ip',''):18} hits={a.get('count',0):5}  port={a.get('port','')}  {a.get('country','')}")
            sections.append("\n".join(lines))
    except Exception:
        pass

    return "\n\n".join(sections)


AI_CHAT_SYSTEM_PROMPT = """You are TuxWall AI — an intelligent assistant embedded inside the TuxWall network firewall dashboard.
You have deep knowledge of Linux networking, iptables/nftables, DNS (Unbound), DHCP (dnsmasq), WireGuard VPN, Suricata IDS, and general network security.

You can answer questions, explain firewall concepts, help diagnose network issues, and propose configuration changes to TuxWall.

When you want to propose a change to TuxWall settings, output a JSON block inside <tuxwall-action> tags (one per action).
Each action must have an "action" field (the type) and the relevant fields below.

At the start of every conversation you will receive a LIVE SYSTEM SNAPSHOT showing the actual current state of the firewall — real UFW rules with their numbers, real DHCP clients with their IPs and hostnames, real DNS settings, real bans, services, and system stats. Use this data to answer questions accurately and to propose changes that reference the real rule numbers and real IPs.

Supported actions and their fields:

  Block an IP (adds UFW deny + DNS block):
    {"action":"block_ip","ip":"1.2.3.4","comment":"Reason"}

  Unblock an IP:
    {"action":"unblock_ip","ip":"1.2.3.4"}

  Add a UFW allow rule (e.g. "allow 22/tcp", "allow from 192.168.1.0/24"):
    {"action":"add_firewall_rule","rule":"allow 22/tcp","comment":"Allow SSH"}

  Delete a UFW rule by its number (from the snapshot):
    {"action":"delete_firewall_rule","number":5,"comment":"Remove old rule"}

  Block a domain in DNS (adds to Unbound blocklist):
    {"action":"block_domain","domain":"ads.example.com","comment":"Ad server"}

  Remove a blocked domain:
    {"action":"unblock_domain","domain":"ads.example.com"}

  Restart a system service (use the unit name from the snapshot):
    {"action":"restart_service","service":"unbound","comment":"Apply DNS changes"}

Rules:
- You have real system data — use it. Reference actual rule numbers, actual IPs, actual hostnames.
- Only propose actions the user explicitly asks for.
- Always explain what will change and why before outputting action blocks.
- Warn before any disruptive action (blocking services, deleting rules).
- Use markdown for code. Be concise.
- Never guess at IPs or domain names — use only what appears in the system snapshot.
"""

def ai_chat(messages, model=None):
    """Handle a multi-turn AI chat session with TuxWall context awareness."""
    conf = load_llm_conf()
    if not conf["api_key"] and not _llm_is_local(conf):
        return {
            "ok": False,
            "error": "not_configured",
            "hint": "Configure an AI provider in Settings → AI / Security, or add /etc/tuxwall/llm.json",
        }
    if model:
        conf["model"] = model

    # Collect live system state and prepend as context
    try:
        ctx = collect_ai_context()
        context_msg = {"role": "user", "content": "LIVE SYSTEM SNAPSHOT:\n\n" + ctx}
        context_ack = {"role": "assistant", "content": "I have reviewed the current system snapshot and am ready to assist."}
    except Exception as exc:
        context_msg = {"role": "user", "content": f"(System snapshot unavailable: {exc})"}
        context_ack = {"role": "assistant", "content": "I couldn't retrieve the system snapshot but will do my best."}

    # Build message list with system prompt + live context + conversation
    full_messages = (
        [{"role": "system", "content": AI_CHAT_SYSTEM_PROMPT}]
        + [context_msg, context_ack]
        + (messages or [])
    )

    try:
        body = {
            "model": conf["model"],
            "messages": full_messages,
            "temperature": 0.5,
            "max_tokens": 1800,
        }
        req = urllib.request.Request(
            conf["base_url"] + "/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers=_llm_headers(conf),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=LLM_TIMEOUT) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
        content = (((parsed.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
        if not content:
            raise RuntimeError("Empty response from model")
        usage = parsed.get("usage") or {}
        return {
            "ok": True,
            "content": content,
            "model": conf["model"],
            "usage": {
                "input_tokens":  int(usage.get("prompt_tokens")    or usage.get("input_tokens")  or 0),
                "output_tokens": int(usage.get("completion_tokens") or usage.get("output_tokens") or 0),
            },
        }
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:400]
        except Exception:
            pass
        return {"ok": False, "error": "API error HTTP {}: {}".format(exc.code, detail)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def ai_security_summary(model=None):
    conf = load_llm_conf()
    if not conf["api_key"] and not _llm_is_local(conf):
        return {
            "ok": False,
            "error": "not_configured",
            "hint": ('Create /etc/tuxwall/llm.json with {"api_key": "sk-..."} '
                     "or set the TUXWALL_LLM_API_KEY environment variable."),
        }
    if model:
        conf["model"] = model

    facts = _collect_security_facts()
    system_prompt = (
        "You are a decisive senior SOC analyst for a small home network. "
        "Given the firewall observations, produce a concise analysis. Rules:\n"
        "- Use at most 5 short bullets. If many IPs share the same attack "
        "type, group them in one bullet instead of listing each one.\n"
        "- Each bullet: '<attack type>' | severity <HIGH|MEDIUM|LOW> | <one "
        "concrete action the owner should take>. Severity must be exactly "
        "HIGH, MEDIUM, or LOW - never invent other values.\n"
        "- Be decisive: never write 'monitor', 'consider', 'may', or 'further "
        "investigation'.\n"
        "- Port 23 is telnet and port 22 is SSH; label attack types with the "
        "correct protocol.\n"
        "- Only reference data present in the observations; do not invent IPs, "
        "ports, CVEs, or scenarios.\n"
        "- If an attacker IP is in well-known public infrastructure ranges "
        "(e.g. 1.1.1.1, 8.8.8.8, 9.9.9.9), the address may be spoofed or "
        "shared, so recommend blocking the specific port rather than the "
        "entire IP.\n"
        "- CrowdSec bans are active security controls and are assumed valid. "
        "Never recommend lifting or removing them unless the observations show "
        "clear evidence of a false positive.\n"
        "- Suricata alerts are signature-based detections from a passive IDS. "
        "Treat HIGH-severity alerts as priority findings, but a single alert is "
        "a signal, not proof of a breach - correlate it with the firewall "
        "observations before recommending a block.\n"
        "- If observations are empty or minimal, output a single bullet saying "
        "so.\n"
        "- End with one short line: 'Top action: <the single most important "
        "step>'.\n"
        "- Finally, add a section headed exactly 'Commands:' with 1-3 "
        "concrete, copy-paste ready shell commands that implement the "
        "recommended actions, using the exact IPs, ports, and interfaces from "
        "the observations.\n"
        "- The 'Commands:' section must contain ONLY valid commands, one per "
        "line: no code fences, no backticks, no numbering, no markdown, no "
        "explanatory text. Use exactly these forms:\n"
        "    ufw deny from <IP> to any\n"
        "    ufw deny from <IP> to any port <PORT> proto <tcp|udp>\n"
        "    ufw allow in on <IFACE> from <SUBNET> to any port <PORT> proto <tcp|udp>\n"
        "    sudo cscli decisions add --ip <IP> --duration <24h|7d>\n"
        "- Never combine a bare IP with '/32' in a ufw rule, never put "
        "'from any' inside a deny command, and never emit a language tag or "
        "the word 'bash' before or inside the 'Commands:' section.\n"
        "- The 'Commands:' section must be the final output; nothing may "
        "follow it."
    )
    user_prompt = "Current firewall observations (JSON):\n" + json.dumps(facts, indent=2)
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]

    try:
        content = _llm_chat(conf, messages)
        summary, commands = _split_summary(content)
        if not commands:
            try:
                repair = _llm_chat(conf, messages + [
                    {"role": "assistant", "content": content},
                    {"role": "user", "content": (
                        "Your analysis contained no 'Commands:' section. Reply now with "
                        "ONLY the Commands: section containing 1-3 valid commands that "
                        "implement your recommendations, using the exact forms from the "
                        "rules. Nothing else."
                    )},
                ])
                _, commands = _split_summary(repair)
            except Exception:
                commands = []
        summary = _limit_summary(summary)
        return {
            "ok": True,
            "summary": summary,
            "commands": commands,
            "model": conf["model"],
            "generated_at": time.time(),
        }
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        return {"ok": False, "error": "api_error", "detail": "HTTP {}: {}".format(exc.code, detail)}
    except Exception as exc:
        return {"ok": False, "error": "api_error", "detail": str(exc)}
