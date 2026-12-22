#!/usr/bin/env python3
"""AI assistant commands (3.4.2): one list, sudoers, docs, tuxwall-diag.

  - pkg/usr/local/lib/tuxwall/agent_commands.py is the only source: the
    shipped opencode.json files carry exactly its shell rules, AGENTS.md
    exactly its generated section; the sudoers file is valid (visudo when
    available), has no wildcard and names only known commands - the
    package's own exist in the repo and are executable;
  - every `sudo ...` in AGENTS.md and the agent skills (and, with
    --context FILE, the command fields of the published agent context
    document) is allowed by the generated sudoers, exact match - except
    commands explicitly given to the owner ("owner runs" on the line, or
    an <!-- owner-only --> block);
  - tuxwall-diag: argument validation (injection attempts refused, as a
    real process too), the redactor against fake secrets of every kind,
    the NAT verdict, the secret collection from fake config files;
  - postinst helpers: sudoers rewrite only where TuxWall wrote it (visudo
    before and after, backup, rollback), AGENTS.md (install, replace an
    unedited copy, splice the section, keep owner edits), the global
    opencode.json permission block (only a TuxWall-shipped block).

    python3 tools/agent_commands_check.py [--context /srv/.../tuxwall.json] [--system]

--system also requires every command path to exist on this machine (run it
on a TuxWall router).
"""
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "pkg")
LIB = os.path.join(PKG, "usr/local/lib/tuxwall")
DIAG_PATH = os.path.join(PKG, "usr/local/sbin/tuxwall-diag")
AGENTS_MD = os.path.join(PKG, "usr/share/tuxwall/AGENTS.md")
SKILLS = os.path.join(PKG, "usr/share/tuxwall/agent-skills")
CONFIGS = [os.path.join(PKG, "etc/tuxwall/opencode.json"), os.path.join(PKG, "usr/share/tuxwall/opencode.default.json"),
           os.path.join(ROOT, "config/opencode.json")]
sys.path[:0] = [LIB, os.path.join(ROOT, "www/includes")]
import agent_commands as ac  # noqa: E402

PASS = FAIL = 0


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def load_diag():
    ld = importlib.machinery.SourceFileLoader("tuxwall_diag", DIAG_PATH)
    spec = importlib.util.spec_from_loader("tuxwall_diag", ld)
    mod = importlib.util.module_from_spec(spec)
    ld.exec_module(mod)
    return mod


# ── generated artifacts ────────────────────────────────────────────────────
def t_generated():
    cmds = ac.commands()
    rules = ac.permission_rules(cmds)
    for p in CONFIGS:
        doc = json.load(open(p))
        perms = doc["permissions"]
        check(ac.apply_permissions(perms) == perms, "%s: permissions == generated (run the generator)" % p)
        sudo = [r for r in perms if r["resource"].startswith("sudo ")]
        check(sudo == rules, "%s: the sudo rules are exactly agent_commands.permission_rules()" % os.path.basename(p))
        check(perms[0] == {"action": "shell", "resource": "*", "effect": "ask"}, "%s: catch-all ask first" % p)
        tail = [r for r in perms[perms.index(sudo[-1]) + 1:] if r["effect"] == "deny"]
        check(len(tail) >= 4, "%s: the secret deny rules stay after the sudo rules" % p)
    check(open(CONFIGS[0], "rb").read() == open(CONFIGS[1], "rb").read(), "opencode.default.json == conffile")
    md = open(AGENTS_MD).read()
    check(md == ac.render_agents_md(md), "AGENTS.md section == agents_md_section() (regenerate)")
    check(md.count(ac.MD_BEGIN) == 1 and md.count(ac.MD_END) == 1, "AGENTS.md: one marked section")
    diag = [c for c in cmds if c.group == "diag"]
    check(all(r["effect"] == "allow" for r in rules if r["resource"].startswith("sudo tuxwall-diag")),
          "diagnostics are allow")
    check(all(r["effect"] == "ask" for r in rules if " restart " in r["resource"]), "restarts are ask")
    check(not [c for c in cmds if c.argv[:2] == (ac.SYSTEMCTL, "restart") and c.argv[2] == "systemd-networkd"],
          "no systemd-networkd restart")
    # 3.5.0: the agent never accepts a licence on anyone's behalf (Ookla's speedtest is the admin's choice)
    texts = [open(p).read() for p in CONFIGS] + [md, ac.sudoers_text(cmds)]
    check(not [c for c in cmds if "speedtest" in " ".join(c.argv) or any("accept-license" in a or "accept-gdpr" in a
                                                                         for a in c.argv)],
          "no speedtest / licence-accepting command for the agent")
    check(not any("speedtest" in t or "--accept-license" in t or "--accept-gdpr" in t for t in texts),
          "opencode.json files + AGENTS.md: no speedtest / --accept-license line")
    need = {"tuxwall-nat", "kea-dhcp4-server", "unbound", "radvd", "wg-quick@wg0", "ssh.socket", "opencanary",
            "suricata", "crowdsec", "crowdsec-firewall-bouncer", "tuxwall-devicewatch", "tuxwall", "nginx"}
    have = {c.argv[2] for c in cmds if c.argv[:2] == (ac.SYSTEMCTL, "restart")}
    check(have == need, "restart lines: %s" % sorted(have ^ need))
    subs = {c.argv[1] for c in diag}
    check(subs == {"health", "nat", "kea", "unbound", "leases", "network", "firewall", "wg", "sockets", "ddns", "ipv6",
                   "wan", "cloudflared", "boot", "service"}, "every tuxwall-diag subcommand listed (%s)" % sorted(subs))
    units = ac.service_units()
    import core_services
    cs = [u.unit for u in core_services.ENTRIES]
    check(len(units) >= len(cs) and "tuxwall-collector" not in units and "ssh" in units and "unbound" in units,
          "service units follow core_services (+ ssh)")
    check(len({c.sudoers for c in cmds}) == len(cmds), "no duplicate sudoers lines")


def t_sudoers():
    text = ac.sudoers_text()
    check(ac.sudoers_owner(text) == "tuxwall", "generated text recognised as TuxWall's")
    check(ac.sudoers_owner(text.replace("health,", "health, /bin/sh,", 1)) == "owner", "an edit is the owner's")
    body = text.split(ac.SUDOERS_MARK, 1)[1].split("\n", 1)[1]
    lines = [ln.strip().rstrip("\\").strip().rstrip(",") for ln in body.splitlines() if ln.startswith("    ")]
    check(len(lines) == len(ac.commands()), "one sudoers line per command (%d)" % len(lines))
    for ln in lines:
        check("*" not in ln and "?" not in ln and "[" not in ln, "no wildcard: " + ln)
        path = ln.split()[0]
        check(path in ac.COMMAND_PATHS, "known command: " + path)
        for arg in ln.split()[1:]:
            if arg.startswith("/"):
                check(arg in ac.COMMAND_PATHS or arg.startswith("/var/log") or arg == "/etc/kea/kea-dhcp4.conf",
                      "known path argument: " + ln)
    for path, what in ac.COMMAND_PATHS.items():
        if what.startswith("tuxwall"):
            rel = path.replace("/var/www/html/", "www/") if path.startswith("/var/www/html/") else "pkg" + path
            f = os.path.join(ROOT, rel)
            check(os.path.isfile(f), "package command exists: " + rel)
            if path.startswith("/usr/local/sbin"):
                check(os.access(f, os.X_OK), "package command executable: " + rel)
        elif "--system" in sys.argv:
            check(os.path.exists(path) or what.startswith("Ookla"), "exists on this machine: " + path)
    check(re.search(r"^tuxwall-agent ALL=\(root\) NOPASSWD: TUXWALL_DIAG, TUXWALL_READ, TUXWALL_REPAIR, TUXWALL_OPS$",
                    text, re.M) is not None, "one user line, root only, the four aliases")
    vis = shutil.which("visudo")
    if vis:
        with tempfile.NamedTemporaryFile("w", suffix=".sudoers", delete=False) as f:
            f.write(text)
        p = subprocess.run([vis, "-cf", f.name], capture_output=True, text=True)
        if p.returncode != 0 and "permission" in (p.stderr + p.stdout).lower():
            print("note: visudo needs root here - syntax not checked")
        else:
            check(p.returncode == 0, "visudo -cf accepts the generated file (%s)" % (p.stderr or p.stdout).strip())
        os.unlink(f.name)
    else:
        print("note: no visudo on this machine - syntax not checked")


# ── sudo commands in the docs ──────────────────────────────────────────────
_SPLIT = re.compile(r"\s*(?:\|\||&&|[;|()]|\$\()\s*")


def sudo_commands_in(text):
    """[(line_no, command)] for every sudo command in code spans / fenced
    blocks that is not given to the owner."""
    out, fenced, owner_block = [], False, False
    for no, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith("<!-- owner-only -->"):
            owner_block = True
            continue
        if line.strip().startswith("<!-- /owner-only -->"):
            owner_block = False
            continue
        if line.strip().startswith("```"):
            fenced = not fenced
            continue
        if owner_block or "owner runs" in line.lower():
            continue
        spans = [line] if fenced else re.findall(r"`([^`]+)`", line)
        for sp in spans:
            for part in _SPLIT.split(sp):
                part = part.strip()
                if part.startswith("sudo "):
                    out.append((no, " ".join(part.split())))
    return out


def allowed_forms():
    forms = set()
    for c in ac.commands():
        forms.add(c.display)
        forms.add(c.display_full)
    return forms


def strip_md_section(text):
    a, b = text.find(ac.MD_BEGIN), text.find(ac.MD_END)
    return text if a < 0 else text[:a] + "\n" * text[a:b].count("\n") + text[b + len(ac.MD_END):]


def t_docs(context=None):
    forms = allowed_forms()
    docs = [(AGENTS_MD, strip_md_section(open(AGENTS_MD).read()))]
    for d in sorted(os.listdir(SKILLS)):
        p = os.path.join(SKILLS, d, "SKILL.md")
        docs.append((p, open(p).read()))
    total = 0
    for p, text in docs:
        for no, cmd in sudo_commands_in(text):
            total += 1
            if "<unit>" in cmd:      # a template: every essential unit must be allowed
                units = ac.service_units()
                if all(cmd.replace("<unit>", u) in forms for u in units):
                    cmd = cmd.replace("<unit>", units[0])
            check(cmd in forms, "%s:%d `%s` is not an allowed sudo line (exact match) - fix it or give it to the "
                  "owner (\"owner runs\")" % (os.path.relpath(p, ROOT), no, cmd))
    check(total >= 20, "found the sudo commands in the docs (%d)" % total)
    # the extractor itself
    t = ("`sudo tuxwall-diag nat`; x `sudo ufw status | grep y` and `ls; sudo wg show`\n"
         "the owner runs `sudo rm -rf /`\n<!-- owner-only -->\n`sudo reboot`\n<!-- /owner-only -->\n"
         "```\nsudo cscli alerts list && sudo iptables -L\n```\n")
    got = [c for _n, c in sudo_commands_in(t)]
    check(got == ["sudo tuxwall-diag nat", "sudo ufw status", "sudo wg show", "sudo cscli alerts list",
                  "sudo iptables -L"], "extractor: spans, pipes, fences, owner exemptions (%r)" % got)
    check("sudo iptables -L" not in forms and "sudo systemctl status unbound --no-pager" not in forms,
          "near misses are not allowed")
    if context:
        doc = json.load(open(context))
        n = 0
        for path, cmd in context_commands(doc):
            n += 1
            check(cmd in forms, "context %s: `%s` not allowed" % (path, cmd))
        check(n >= 10, "context: found the agent-run commands (%d)" % n)


def context_commands(doc):
    """sudo commands in the fields an agent RUNS: collect lists, probes,
    command groups, quick commands (fix steps are owner-approved prose)."""
    fields = []
    for i, e in enumerate(doc.get("downtime_playbook") or []):
        for j, c in enumerate(e.get("collect") or []):
            fields.append(("downtime_playbook[%d].collect[%d]" % (i, j), c))
    for j, c in enumerate((doc.get("incident_first_step") or {}).get("collect_bundle") or []):
        fields.append(("incident_first_step.collect_bundle[%d]" % j, c))
    for k, v in (doc.get("command_groups") or {}).items():
        fields.append(("command_groups." + k, v))
    for k, v in (doc.get("quick_commands") or {}).items():
        fields.append(("quick_commands." + k, v))
    for k, v in (doc.get("reference_healthy_state") or {}).items():
        for j, e in enumerate(v if isinstance(v, list) else []):
            if isinstance(e, dict) and "probe" in e:
                fields.append(("reference_healthy_state.%s[%d].probe" % (k, j), e["probe"]))
    out = []
    for path, val in fields:
        for s in val if isinstance(val, list) else [val]:
            if not isinstance(s, str) or "owner runs" in s.lower():
                continue
            s = s.split("   (")[0].split(" (")[0] if not s.startswith("(") else s
            for part in _SPLIT.split(s):
                part = part.strip()
                if part.startswith("sudo "):
                    out.append((path, " ".join(part.split())))
    return out


# ── tuxwall-diag ───────────────────────────────────────────────────────────
def t_diag_args(d):
    units = ac.service_units()
    ok = [(["nat"], ("nat", None, 50)), (["kea", "-n", "200"], ("kea", None, 200)), (["boot", "-n", "500"],
          ("boot", None, 500)), (["service", "unbound"], ("service", "unbound", 50)),
          (["service", "wg-quick@wg0", "-n", "1"], ("service", "wg-quick@wg0", 1)),
          (["service", "crowdsec-dedupe.timer"], ("service", "crowdsec-dedupe.timer", 50))]
    for argv, want in ok:
        try:
            got = d.parse_args(argv, units)
        except d.Refused as exc:
            got = "refused %s" % exc
        check(got == want, "accepted %r -> %r" % (argv, got))
    bad = [[], ["--help"], ["nat;id"], ["nat", "-n", "50"], ["kea", "-n", "501"], ["kea", "-n", "0"],
           ["kea", "-n", "050"], ["kea", "-n", "-1"], ["kea", "-n", "5 0"], ["kea", "-n", "50x"], ["kea", "-n"],
           ["kea", "-n", "50", "-n", "50"], ["kea", "--lines", "50"], ["service"], ["service", "sshd"],
           ["service", "../../etc/shadow"], ["service", "unbound;id"], ["service", "unbound", "--no-pager"],
           ["service", "unbound.service"], ["service", "tuxwall-collector"], ["service", "$(id)"],
           ["service", "unbound", "-n", "9999"], ["NAT"], ["nat", ""], ["/etc/shadow"], ["leases", "-n", "50"],
           ["kea\n"], ["service", "unbound\n"]]
    for argv in bad:
        try:
            d.parse_args(argv, units)
            check(False, "refused %r" % argv)
        except d.Refused:
            check(True, "")
    # as a real process (non-root): refusal before anything runs
    env = dict(os.environ, PYTHONPATH="")
    for argv in (["nat;id"], ["service", "../../etc/shadow"], ["kea", "-n", "1000"]):
        p = subprocess.run([sys.executable, "-I", "-c",
                            "import sys; sys.path[:0]=%r; import importlib.machinery as m; "
                            "l=m.SourceFileLoader('d', %r); mod=l.load_module(); sys.exit(mod.main(%r))"
                            % ([LIB, os.path.join(ROOT, "www/includes")], DIAG_PATH, argv)],
                           capture_output=True, text=True, env=env)
        check(p.returncode == 2 and "refused" in p.stderr and not p.stdout, "process refuses %r" % argv)


FAKE = {
    "agent_pw": "a3f9c1d2e4b5a6978877665544332211aabbccddeeff0011",
    "wg_priv": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
    "wg_psk": "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=",
    "cf_token": "eyJhIjoiMTIzNDU2Nzg5MGFiY2RlZiIsInQiOiJhYmNkZWYxMjM0NTYiLCJzIjoiTWpBeU5pMHhNaTB3TkEifQ==",
    "abuse_ch": "0d3f5c7a9b1e2f4a6c8d0e1f3a5b7c9d1e3f5a7b9c1d3e5f",
    "abuseipdb": "4f8e2a1c9d7b3e5f6a0c8d2e4b6a8c0e2d4f6a8b0c2e4d6f8a0b2c4e6d8f0a2c4e6d8f0a2b4c6",
    "ntfy": "tk_AgQdq7mVBoFD37zQVN29RhuMzNIz2",
    "crowdsec": "Xk3jPq8vZr2LmN5tYw7bQc1sDf4gHh6",
    "totp": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
    "pw_hash": "$y$j9T$F5Jx5fExrKuPp53xLKQ..1$X3DX6M94c7o.9agCG9G317fhZg9SqC.5i5rd.RhAtQ7",
    "sha_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "api_key": "sk-test-0123456789abcdefABCDEF0123456789",
    "url_pw": "S3cr3tUrlPass",
    "openwrt_pw": "owrt-PaSsw0rd-123",
}
_KT = "OPENSSH " + "PRIVATE KEY-----"      # split: no key-shaped literal in the repo
PEM = ("-----BEGIN " + _KT + "\nZmFrZS1maXh0dXJlLW5vdC1hLWtleS0wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcA==\n"
       "-----END " + _KT + "\n")


def t_redactor(d):
    f = FAKE
    samples = {
        "agent password env": "OPENCODE_SERVER_PASSWORD=%s\nTUXWALL_AGENT_PASSWORD=%s\n" % (f["agent_pw"], f["agent_pw"]),
        "wireguard config": "[Interface]\nAddress = 10.0.0.1/24\nPrivateKey = %s\n[Peer]\nPresharedKey=%s\n"
                            % (f["wg_priv"], f["wg_psk"]),
        "cloudflared cmdline": "  CGroup: /system.slice/cloudflared.service\n   1234 /usr/bin/cloudflared --no-autoupdate "
                               "tunnel run --token %s\n" % f["cf_token"],
        "cloudflared bare token": "token file: %s\n" % f["cf_token"],
        "abuse.ch key json": '{"auth_key": "%s", "enabled": true}' % f["abuse_ch"],
        "abuseipdb yaml": "abuseipdb:\n  api_key: %s\n" % f["abuseipdb"],
        "ntfy token": '{"ntfy_url": "https://ntfy.sh/x", "ntfy_token": "%s"}\nAuthorization: Bearer %s\n'
                      % (f["ntfy"], f["ntfy"]),
        "crowdsec bouncer": "api_url: http://127.0.0.1:8080/\napi_key: %s\n" % f["crowdsec"],
        "crowdsec lapi creds": "url: http://127.0.0.1:8080\nlogin: localhost\npassword: %s\n" % f["crowdsec"],
        "totp secret": '{"users": [{"name": "admin", "totp_secret": "%s"}]}' % f["totp"],
        "password hash (crypt)": "admin:%s:20000:0:99999:7:::\n" % f["pw_hash"],
        "password hash (json)": '{"hash": "%s", "salt": "x"}' % f["sha_hash"],
        "tls private key": "cert ok\n" + PEM + "done\n",
        "provider apiKey": '"settings": {"apiKey": "%s", "baseURL": "http://x"}' % f["api_key"],
        "url password": "upstream https://admin:%s@ntfy.example/topic\n" % f["url_pw"],
        "sshpass": "  2345 /usr/bin/sshpass -p %s ssh root@ap\n" % f["openwrt_pw"],
        "netplan wifi": "wifis:\n  wlan0:\n    access-points:\n      home:\n        password: %s\n" % f["openwrt_pw"],
        "kea control socket": '"control-socket": {"socket-type": "http", "password": "%s"}' % f["url_pw"],
    }
    for name, text in samples.items():
        r = d.Redactor(())
        out = r(text)
        leaked = [k for k, v in f.items() if v in out]
        check(not leaked and r.count > 0, "redactor (patterns only) - %s: leaked %s, %d hits" % (name, leaked, r.count))
    # value-based: bare secrets anywhere (log lines, odd formats)
    r = d.Redactor(list(f.values()))
    blob = " | ".join("log line with %s inside" % v for v in f.values())
    out = r(blob)
    check(not [k for k, v in f.items() if v in out] and r.count >= len(f), "redactor (values): every value hidden")
    # nothing else is touched
    benign = ("MASQUERADE on enp5s0: present\n-A POSTROUTING -o enp5s0 -j MASQUERADE\nsocket on enp6s0: present\n"
              "keepalive: 25\npublic key: 8mKvXq3=\nlistening port: 51820\nlatest handshake: 1 minute ago\n"
              "bypass-lan: yes\ntoken-bucket: 10\n192.168.1.10  aa:bb:cc:dd:ee:ff  laptop\n")
    r = d.Redactor(())
    check(r(benign).replace("token-bucket: <redacted>", "token-bucket: 10") == benign,
          "redactor leaves ordinary diagnostics alone (%r)" % r(benign))
    check(d.Redactor(["short"]).values == [], "values shorter than 8 characters are not used")


def t_collect_secrets(d):
    files = {
        "/etc/tuxwall/agent-password.env": "OPENCODE_SERVER_PASSWORD=%s\n" % FAKE["agent_pw"],
        "/etc/wireguard/wg0.conf": "[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = pub\nPresharedKey = %s\n"
                                   % (FAKE["wg_priv"], FAKE["wg_psk"]),
        "/etc/cloudflared/token": FAKE["cf_token"] + "\n",
        "/etc/tuxwall/devices/abuse-ch.key": FAKE["abuse_ch"] + "\n",
        "/etc/tuxwall/alerts.json": json.dumps({"ntfy_token": FAKE["ntfy"], "ntfy_url": "https://ntfy.sh/topic-abcdefgh"}),
        "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml": "api_key: %s\n" % FAKE["crowdsec"],
        "/etc/tuxwall/auth.json": json.dumps({"users": [{"hash": FAKE["sha_hash"], "totp_secret": FAKE["totp"]}]}),
        "/etc/tuxwall/opencode.local.json": json.dumps({"providers": {"x": {"settings": {"apiKey": FAKE["api_key"]}}}}),
        "/etc/tuxwall/plugins/openwrt/config.json": json.dumps({"password": FAKE["openwrt_pw"]}),
        "/etc/tuxwall/reporting.json": json.dumps({"key": FAKE["abuseipdb"], "url": "https://x"}),
    }

    def read(p, limit=0):
        return files.get(p)

    def globber(pat):
        rx = re.compile("^" + re.escape(pat).replace(r"\*", "[^/]*") + "$")
        return sorted(p for p in files if rx.match(p))
    vals = d.collect_secrets(read, globber)
    for k in ("agent_pw", "wg_priv", "wg_psk", "cf_token", "abuse_ch", "ntfy", "crowdsec", "sha_hash", "totp",
              "api_key", "openwrt_pw", "abuseipdb"):
        check(FAKE[k] in vals, "collect_secrets finds %s" % k)
    check("pub" not in vals, "public keys are not secrets")


def t_diag_logic(d):
    import ipaddress
    lan = [ipaddress.ip_network("192.168.1.0/24"), ipaddress.ip_network("192.168.10.0/24")]
    mv = d.masquerade_verdict
    ipt = "-P POSTROUTING ACCEPT\n-A POSTROUTING -o eth0 -j MASQUERADE\n"
    check(mv(ipt, "", "eth0", lan)[0], "MASQUERADE -o wan -> present")
    check(not mv(ipt, "", "eth1", lan)[0], "other interface -> missing")
    check(not mv("-P POSTROUTING ACCEPT\n", "", "eth0", lan)[0], "no rule -> missing")
    vpn_only = "-A POSTROUTING -s 10.0.0.0/24 -o eth0 -j MASQUERADE\n"
    ok, why = mv(vpn_only, "", "eth0", lan)
    check(not ok and "192.168.1.0/24" in why, "only the VPN subnet masqueraded -> missing for the LAN (%s)" % why)
    both = vpn_only + "-A POSTROUTING -s 192.168.0.0/16 -o eth0 -j MASQUERADE\n"
    check(mv(both, "", "eth0", lan)[0], "source rules covering every LAN network -> present")
    check(not mv("-A POSTROUTING ! -s 192.168.1.0/24 -o eth0 -j MASQUERADE\n", "", "eth0", lan)[0],
          "negated source never counts")
    check(mv("", '\t\toifname "eth0" masquerade\n', "eth0", lan)[0], "nft masquerade -> present")
    check(not mv("", '\t\toifname "eth0" ip saddr 10.0.0.0/24 masquerade\n', "eth0", lan)[0],
          "nft masquerade for the VPN only -> missing")
    ipj = [{"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
           {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "100.64.1.2", "prefixlen": 24}]},
           {"ifname": "eth1", "addr_info": [{"family": "inet", "local": "192.168.1.1", "prefixlen": 24}]},
           {"ifname": "eth1.10", "addr_info": [{"family": "inet", "local": "192.168.10.1", "prefixlen": 24}]},
           {"ifname": "wg0", "addr_info": [{"family": "inet", "local": "10.0.0.1", "prefixlen": 24}]}]
    check([str(n) for n in d.lan_networks(ipj, "eth0")] == ["192.168.1.0/24", "192.168.10.0/24"],
          "LAN networks: private, not WAN/lo/wg")
    calls = []

    def fake_run(args, timeout=20):
        calls.append(args)
        if args[:3] == ["iptables", "-w", "5"]:
            return 0, "-P POSTROUTING ACCEPT\n"
        if args[0] == "nft":
            return 1, "Error: No such file or directory\n"
        if args[:2] == ["systemctl", "show"]:
            return 0, "ActiveState=active\nSubState=exited\nResult=success\n"
        if args[:2] == ["ip", "-j"]:
            return 0, json.dumps(ipj)
        return 0, ""
    saved = d.run, d.detect_wan
    d.run, d.detect_wan = fake_run, (lambda: ("eth0", "test"))
    try:
        o = d.Out()
        d.sub_nat(o, 50)
        text = o.text()
    finally:
        d.run, d.detect_wan = saved
    check("MASQUERADE on eth0: missing (no masquerade rule on eth0)" in text and "sudo systemctl restart tuxwall-nat" in text,
          "nat: missing rule -> 'missing' + the repair line")
    check(all(a[0] in ("iptables", "nft", "systemctl", "ip") for a in calls) and
          not any(x in ("-A", "-I", "-D", "-F", "restart", "start", "stop") for a in calls for x in a),
          "nat only reads (%r)" % calls)
    src = open(DIAG_PATH).read()
    check(src.startswith("#!/usr/bin/python3 -I\n"), "isolated interpreter (-I: no PYTHON* env, no user site)")
    check("sys.dont_write_bytecode = True" in src, "no __pycache__ written by root (web root stays clean)")
    check("shell=True" not in src and "os.system" not in src and "eval(" not in src, "no shell, no eval")
    for forbidden in ("restart", "reload", "-F", "--flush", "kill"):
        check(not re.search(r'\["[a-z-]+",[^\]]*"%s"' % re.escape(forbidden), src),
              "tuxwall-diag never runs %s" % forbidden)


# ── postinst helpers ───────────────────────────────────────────────────────
LEGACY_341 = None


def fake_visudo(d, ok=True, all_ok=True):
    p = os.path.join(d, "visudo")
    with open(p, "w") as f:
        f.write("#!/bin/sh\nif [ \"$1\" = -cf ]; then exit %d; fi\nexit %d\n" % (0 if ok else 1, 0 if all_ok else 1))
    os.chmod(p, 0o755)
    return p


def put(path, text):
    if os.path.exists(path):
        os.chmod(path, 0o640)
    with open(path, "w") as f:
        f.write(text)


def t_diag_cloudflared(d):
    """tuxwall-diag cloudflared: runs the Cloudflare Tunnel plugin helper's read-only status only when it is
    installed root-only; otherwise a clear "not installed" message. Output lines carry no file contents."""
    import types
    check(d.parse_args(["cloudflared"], ()) == ("cloudflared", None, 50), "tuxwall-diag cloudflared accepted")
    for bad in (["cloudflared", "-n", "5"], ["cloudflared", "restart"], ["cloudflared", "adopt"]):
        try:
            d.parse_args(bad, ())
            check(False, "refused: %s" % bad)
        except d.Refused:
            check(True, "refused: %s" % bad)
    lines = [ln.strip().rstrip(" ,\\") for ln in ac.sudoers_text().splitlines()]
    check("/usr/local/sbin/tuxwall-diag cloudflared" in lines, "sudoers: the exact line tuxwall-diag cloudflared")
    check(not [ln for ln in lines if "tuxwall-cloudflared-helper" in ln],
          "sudoers: the helper itself is never listed (only through tuxwall-diag)")

    def st(mode, uid=0):
        return types.SimpleNamespace(st_mode=mode, st_uid=uid)

    def lstat_of(table):
        def lstat(p):
            if p not in table:
                raise FileNotFoundError(p)
            return table[p]
        return lstat
    h, sb = "/usr/local/sbin/tuxwall-cloudflared-helper", "/usr/local/sbin"
    ok_dir = st(0o40755)
    check(d.cfd_helper_problem(h, lstat_of({sb: ok_dir})) == "not installed", "helper absent -> not installed")
    check(d.cfd_helper_problem(h, lstat_of({h: st(0o100755), sb: ok_dir})) == "", "root-owned 0755 helper -> run")
    check("not root-owned" in d.cfd_helper_problem(h, lstat_of({h: st(0o100755, 1000), sb: ok_dir})),
          "helper owned by a user -> not run")
    check("writable" in d.cfd_helper_problem(h, lstat_of({h: st(0o100775), sb: ok_dir})),
          "group-writable helper -> not run")
    check("not a regular file" in d.cfd_helper_problem(h, lstat_of({h: st(0o120777), sb: ok_dir})),
          "symlinked helper -> not run")
    check("root-only directory" in d.cfd_helper_problem(h, lstat_of({h: st(0o100755), sb: st(0o40777)})),
          "world-writable directory -> not run")
    # not installed: the message, no helper call
    calls = []
    old = (d.CFD_HELPER, d.run)
    try:
        d.CFD_HELPER = "/nonexistent/tuxwall-cloudflared-helper"
        d.run = lambda args, timeout=20: (calls.append(list(args)) or (0, ""))
        o = d.Out()
        d.sub_cloudflared(o, 50)
        text = o.text()
        check("Cloudflare Tunnel plugin helper: not installed." in text and "setup-helper.sh" in text,
              "not installed -> clear message with the owner's setup command")
        check(not [c for c in calls if "tuxwall-cloudflared-helper" in " ".join(c)], "... and the helper is not run")
    finally:
        d.CFD_HELPER, d.run = old
    now = 1_000_000
    sample = {"package": {"binary": "/usr/bin/cloudflared", "version": "2025.9.1", "source": "apt",
                          "candidate": "2025.10.0"},
              "repo": [{"file": "/etc/apt/sources.list.d/cloudflared.list", "signed_by": "/usr/share/keyrings/k.gpg",
                        "keyring_present": True}],
              "tunnels": [{"unit": "cloudflared.service", "active_state": "active", "sub_state": "running",
                           "unit_file_state": "enabled", "ownership": "external", "auth": "token-file",
                           "management": "remote", "started_at": now - 7200, "restart_policy": "on-failure",
                           "flags": ["--no-autoupdate", "--token-file"], "pid": 42,
                           "dropins": [{"path": "/etc/systemd/system/cloudflared.service.d/10-x.conf"}],
                           "metrics": {"address": "127.0.0.1:20241", "source": "listening socket"},
                           "stats": {"ok": True, "connections": 4, "locations": ["fra08", "ams01"],
                                     "registrations": 6, "version": "2025.9.1"},
                           "journal": {"registrations": 6, "unregistrations": 2, "errors": 1,
                                       "last_errors": ["ERR Connection terminated error=timeout"]}}],
              "files": [{"path": "/etc/cloudflared/token", "exists": True, "mode": "0600", "uid": 0,
                         "kind": "referenced"},
                        {"path": "/etc/cloudflared/token.bak-1", "exists": True, "mode": "0600", "uid": 0,
                         "kind": "stray-backup"}]}
    out = "\n".join(d.cfd_status_lines(sample, now=now))
    for want in ("cloudflared: installed 2025.9.1 (source apt, apt candidate 2025.10.0)",
                 "tunnel cloudflared.service: active, running/enabled, ownership external, auth token-file",
                 "connections 4, edge fra08,ams01, up 2 h, registrations since start 6",
                 "metrics 127.0.0.1:20241 (listening socket), restart=on-failure, flags --no-autoupdate --token-file",
                 "journal 24 h: 6 registered, 2 unregistered, 1 errors",
                 "file /etc/cloudflared/token.bak-1 mode 0600 uid 0: stray-backup"):
        check(want in out, "status line: %s" % want)
    check("tunnels: none" in "\n".join(d.cfd_status_lines({"package": {}}, now=now)), "no tunnel -> tunnels: none")


def t_sudoers_install():
    with tempfile.TemporaryDirectory() as d:
        sd = os.path.join(d, "etc", "sudoers.d")
        os.makedirs(sd)
        path, bk = os.path.join(sd, "tuxwall-agent"), os.path.join(d, "bk")
        vis = fake_visudo(d)
        rc, msg = ac.sudoers_install(path, visudo=vis, backup_dir=bk)
        check(rc == 0 and not os.path.exists(path), "absent, no --force -> not created (%s)" % msg)
        rc, msg = ac.sudoers_install(path, force=True, visudo=vis, backup_dir=bk)
        check(rc == 10 and open(path).read() == ac.sudoers_text(), "--force writes it")
        check(oct(os.stat(path).st_mode & 0o777) == "0o440", "mode 0440")
        check(not [f for f in os.listdir(sd) if f != "tuxwall-agent"], "no temp file left in sudoers.d")
        rc, _m = ac.sudoers_install(path, visudo=vis, backup_dir=bk)
        check(rc == 0, "current -> nothing")
        # an older generator version (intact marker) -> rewritten, backup kept
        old_body = "Cmnd_Alias TUXWALL_DIAG = /usr/local/sbin/tuxwall-diag nat\ntuxwall-agent ALL=(root) NOPASSWD: TUXWALL_DIAG\n"
        old = "# old\n" + ac.SUDOERS_MARK + hashlib.sha256(old_body.encode()).hexdigest() + "\n" + old_body
        put(path, old)
        rc, msg = ac.sudoers_install(path, visudo=vis, backup_dir=bk)
        check(rc == 10 and open(path).read() == ac.sudoers_text() and os.listdir(bk), "older generated -> rewritten + backup")
        # the 3.4.1 heredoc (known hash) -> rewritten
        if LEGACY_341:
            put(path, LEGACY_341)
            rc, msg = ac.sudoers_install(path, visudo=vis, backup_dir=bk)
            check(rc == 10, "3.4.1 setup-opencode-agent.sh file -> rewritten (%s)" % msg)
        # owner edit -> left alone
        edited = ac.sudoers_text().replace("health, \\", "health, \\\n    /usr/bin/id, \\", 1)
        put(path, edited)
        rc, msg = ac.sudoers_install(path, visudo=vis, backup_dir=bk)
        check(rc == 3 and open(path).read() == edited, "edited -> left alone (%s)" % msg)
        # visudo rejects the new file -> unchanged
        put(path, old)
        rc, msg = ac.sudoers_install(path, visudo=fake_visudo(d, ok=False), backup_dir=bk)
        check(rc == 1 and open(path).read() == old, "visudo -cf fails -> unchanged (%s)" % msg)
        # the whole configuration fails afterwards -> previous file back
        rc, msg = ac.sudoers_install(path, visudo=fake_visudo(d, all_ok=False), backup_dir=bk)
        check(rc == 1 and open(path).read() == old, "visudo -c fails after the move -> previous file back (%s)" % msg)
        check(oct(os.stat(path).st_mode & 0o777) == "0o440", "restored file mode 0440")


def t_agents_md():
    shipped = open(AGENTS_MD).read()
    rc, _m, new = ac.update_agents_md(None, shipped)
    check(rc == 10 and new == shipped, "missing -> shipped copy")
    check(ac.update_agents_md(shipped, shipped)[0] == 0, "current -> nothing")
    old = "# old shipped copy\n"
    saved = ac.KNOWN_AGENTS_MD
    ac.KNOWN_AGENTS_MD = saved + (hashlib.sha256(old.encode()).hexdigest(),)
    try:
        rc, msg, new = ac.update_agents_md(old, shipped)
    finally:
        ac.KNOWN_AGENTS_MD = saved
    check(rc == 10 and new == shipped, "unedited earlier copy -> replaced whole (%s)" % msg)
    own = "# my router\nhostname x\n\n" + ac.MD_BEGIN + "\nold list\n" + ac.MD_END + "\n\n## my notes\nkeep\n"
    rc, msg, new = ac.update_agents_md(own, shipped)
    check(rc == 10 and new.startswith("# my router\nhostname x\n") and new.endswith("## my notes\nkeep\n")
          and "sudo tuxwall-diag nat" in new and "old list" not in new, "marked section spliced, owner text kept")
    check(ac.update_agents_md(new, shipped)[0] == 0, "spliced -> idempotent")
    legacy = ("# my box enp5s0\n\n" + ac.STALE_PARAGRAPHS[1][0] + "- other rule\n\n" + ac._PREAPPROVED_OLD
              + "\n## Offline operation\nmine\n")
    rc, msg, new = ac.update_agents_md(legacy, shipped)
    check(rc == 10 and "sudo iptables -t nat" not in new and "sudo tuxwall-diag nat" in new and "# my box enp5s0" in new
          and "## Offline operation\nmine\n" in new and new.count(ac.MD_BEGIN) == 1 and "replaced" in msg,
          "owner-edited 3.4.1 copy: stale paragraphs replaced, owner text kept (%s)" % msg)
    rc, msg, new = ac.update_agents_md("# fully custom\n", shipped)
    check(rc == 10 and new.startswith("# fully custom\n") and new.count(ac.MD_BEGIN) == 1 and "appended" in msg,
          "custom file -> section appended")
    check(ac.update_agents_md(new, shipped)[0] == 0, "appended -> idempotent")
    # 3.5.3 "Reading the data correctly": added once to owner-edited copies, before the command section
    rc, msg, new = ac.update_agents_md(own, shipped)
    check(ac.READING_HEAD in shipped and new.count(ac.READING_HEAD) == 1
          and new.index(ac.READING_HEAD) < new.index(ac.MD_BEGIN) and "latest handshake" in new
          and "origin `cscli`" in new.replace("\n  ", " ") and new.endswith("## my notes\nkeep\n"),
          "reading section added to an owner-edited copy before the command section")
    mine = own.replace("hostname x\n", "hostname x\n\n" + ac.READING_HEAD + " (mine)\nmy text\n")
    rc, msg, new = ac.update_agents_md(mine, shipped)
    check(new.count(ac.READING_HEAD) == 1 and "my text" in new, "an existing reading section is kept as is")
    check(hashlib.sha256(shipped.encode()).hexdigest() not in ac.KNOWN_AGENTS_MD,
          "the current shipped copy is not listed as an earlier one (add it to KNOWN_AGENTS_MD at the next change)")


def t_global_config():
    shipped = json.load(open(CONFIGS[1]))["permissions"]
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "opencode.json")
        v1 = {"edit": "ask", "bash": {"*": "ask", "wg show": "allow"}}
        saved = ac.KNOWN_PERMISSION_BLOCKS
        ac.KNOWN_PERMISSION_BLOCKS = saved + (ac._canon(v1),)
        try:
            doc = {"$schema": "https://opencode.ai/config.json", "model": "ollama/x", "provider": {"ollama": {"o": 1}},
                   "permission": v1}
            open(p, "w").write(json.dumps(doc))
            rc, msg, new = ac.update_global_config(p, shipped)
            nd = json.loads(new or "{}")
            check(rc == 10 and nd.get("permissions") == shipped and "permission" not in nd
                  and nd["model"] == "ollama/x" and nd["provider"] == {"ollama": {"o": 1}}
                  and list(nd) == ["$schema", "model", "provider", "permissions"],
                  "V1 TuxWall block -> V2 block, model/provider kept (%s)" % msg)
            open(p, "w").write(new)
            check(ac.update_global_config(p, shipped)[0] == 0, "updated -> idempotent")
            doc["permission"] = dict(v1, extra="allow")
            open(p, "w").write(json.dumps(doc))
            rc, msg, new = ac.update_global_config(p, shipped)
            check(rc == 3 and new is None, "edited block -> left alone (%s)" % msg)
            open(p, "w").write("{not json")
            check(ac.update_global_config(p, shipped)[0] == 3, "invalid JSON -> left alone")
            check(ac.update_global_config(os.path.join(d, "none.json"), shipped)[0] == 0, "absent -> nothing")
        finally:
            ac.KNOWN_PERMISSION_BLOCKS = saved
    check(len(ac.KNOWN_PERMISSION_BLOCKS) >= 9 and len(ac.KNOWN_AGENTS_MD) >= 5 and len(ac.LEGACY_SUDOERS) == 3,
          "known earlier versions listed")


def t_postinst():
    src = open(os.path.join(PKG, "DEBIAN/postinst")).read()
    step = src[src.index('step 16 "AI assistant'):src.index('step 17')]
    check(step.index("agents_md_install") < step.index("agent_commands_update"), "step 16: AGENTS.md, then commands")
    fn = src[src.index("agent_commands_update() {"):]
    fn = fn[:fn.index("\n}\n")]
    check("sudoers-install" in fn and "--force" not in fn and "agent-files" in fn, "postinst never forces the sudoers")
    setup = open(os.path.join(PKG, "usr/local/share/tuxwall/scripts/setup-opencode-agent.sh")).read()
    check("sudoers-install --force" in setup and "Cmnd_Alias" not in setup, "setup script uses the generator only")


def main(argv):
    global LEGACY_341
    context = None
    if "--context" in argv:
        context = argv[argv.index("--context") + 1]
    fx = os.path.join(ROOT, "tools", "fixtures", "sudoers-tuxwall-agent-3.4.1")
    if os.path.exists(fx):
        LEGACY_341 = open(fx).read()
        check(hashlib.sha256(LEGACY_341.encode()).hexdigest() == ac.LEGACY_SUDOERS[0], "3.4.1 fixture hash")
    d = load_diag()
    t_generated()
    t_sudoers()
    t_docs(context)
    t_diag_args(d)
    t_redactor(d)
    t_collect_secrets(d)
    t_diag_logic(d)
    t_diag_cloudflared(d)
    t_sudoers_install()
    t_agents_md()
    t_global_config()
    t_postinst()
    print("agent_commands_check: {} passed, {} failed".format(PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
