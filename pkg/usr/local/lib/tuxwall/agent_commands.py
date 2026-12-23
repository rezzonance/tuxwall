#!/usr/bin/env python3
"""The AI assistant's root commands - ONE list (3.4.2).

The assistant (user tuxwall-agent) may run a fixed set of exact command
lines with sudo. This list generates all three places that must agree:

  /etc/sudoers.d/tuxwall-agent   what sudo allows (sudo-rs on Ubuntu 26.04
                                 matches arguments exactly - no wildcards,
                                 so every allowed line is listed; a command
                                 without arguments is written with "" =
                                 "no arguments at all")
  opencode.json "permissions"    the shell rules: read-only diagnostics run
                                 without a prompt, repairs ask the owner
  AGENTS.md                      the "Commands you may run with sudo"
                                 section between the tuxwall:agent-commands
                                 markers

Read-only diagnostics go through /usr/local/sbin/tuxwall-diag (fixed
subcommands, secrets redacted). tools/agent_commands_check.py checks that
every `sudo ...` in AGENTS.md and the agent skills is allowed here.

  agent_commands.py sudoers | permissions | agents-md
      print the generated text (sudoers file, JSON rules, AGENTS.md section)
  agent_commands.py sudoers-install [--path P] [--force] [--check]
                    [--visudo V] [--backup-dir D]
      postinst: rewrite the sudoers file only where TuxWall wrote it (a
      known earlier setup-opencode-agent.sh version, or this generator's
      marker with an intact checksum); visudo checks the new file before it
      is moved in and the whole configuration after (failure -> previous
      file back). An edited file is left alone with a note. --force
      (setup-opencode-agent.sh) also writes a missing or edited file.
      Exit 0 = nothing to do, 10 = written, 3 = left alone, 1 = error.
  agent_commands.py agent-files [--home H] [--user U] [--agents-md SRC]
                    [--default-config SRC] [--backup-dir D] [--check]
      postinst: the agent's ~/.config/opencode/AGENTS.md (the one opencode
      loads) and the permission block of its ~/.config/opencode/opencode.json
      - see update_agents_md() / update_global_config(). Exit 0 / 10 / 3.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

AGENT_USER = "tuxwall-agent"
DIAG = "/usr/local/sbin/tuxwall-diag"
SUDOERS = "/etc/sudoers.d/tuxwall-agent"
VISUDO = "/usr/sbin/visudo"
BACKUP_DIR = "/var/backups/tuxwall"
SHIPPED_AGENTS_MD = "/usr/share/tuxwall/AGENTS.md"
SHIPPED_CONFIG = "/usr/share/tuxwall/opencode.default.json"
INCLUDES = ("/var/www/html/includes",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..", "..", "www", "includes"))

RC_NOTHING, RC_WRITTEN, RC_LEFT, RC_ERROR = 0, 10, 3, 1
MORE_LINES = 200          # the one "more lines" variant listed for the log subcommands
MAX_LINES = 500           # tuxwall-diag's own bound for -n

# ── the diagnostics (tuxwall-diag subcommands) ─────────────────────────────
DIAG_SUBS = (
    ("health", "every essential service (running/degraded/stopped) + the functional checks"),
    ("nat", "LAN NAT: POSTROUTING rules and \"MASQUERADE on <wan>: present/missing\""),
    ("kea", "DHCP: Kea's config (secrets hidden), its socket on each LAN interface, recent log"),
    ("unbound", "DNS: unbound-control status, listen addresses, a local and a recursive test query"),
    ("leases", "current DHCP leases"),
    ("network", "netplan + systemd-networkd files (secrets hidden), networkctl, addresses, routes"),
    ("firewall", "ufw status + nftables tables/chains summary"),
    ("wg", "wg show (no private keys)"),
    ("sockets", "listening TCP/UDP sockets with their processes (ss -lntup)"),
    ("ddns", "Dynamic DNS: entries, detected addresses, last updates and errors (no tokens), its timer + journal"),
    ("ipv6", "IPv6 prefix delegation: TuxWall or managed outside (reasons), per network, the take-over preview"),
    ("wan", "WAN failover (3.6.4): which line is active and why, both lines' health, the backup's sign-in page "
            "check, the monitor's rules/tables/nft table, recent switches; read-only (no switch command)"),
    ("cloudflared", "Cloudflare Tunnel: status from the plugin's root helper (tunnels, connections, version, token "
                    "file modes; no secrets), or \"helper not installed\""),
    ("boot", "this boot's warnings and errors, failed units"),
)
LOG_SUBS = ("kea", "boot")   # + service: accept -n N (1..MAX_LINES)

# ── other read-only commands (kept from the 3.2-3.4.1 allowlist) ───────────
_STATUS_UNITS = ("tuxwall", "tuxwall-agent", "unbound", "kea-dhcp4-server", "nginx", "suricata", "crowdsec",
                 "crowdsec-firewall-bouncer", "systemd-networkd", "tuxwall-nat")
_ACTIVE_UNITS = ("tuxwall", "tuxwall-agent", "unbound", "kea-dhcp4-server", "nginx", "suricata", "crowdsec",
                 "systemd-networkd")
_JOURNAL_UNITS = ("tuxwall", "tuxwall-agent", "unbound", "kea-dhcp4-server", "nginx", "suricata", "crowdsec",
                  "systemd-networkd")

# ── repairs: the owner approves each one in the chat ───────────────────────
# no systemd-networkd restart (it can drop the WAN lease and LAN addresses)
RESTART_UNITS = ("tuxwall-nat", "kea-dhcp4-server", "unbound", "radvd", "wg-quick@wg0", "ssh.socket", "opencanary",
                 "suricata", "crowdsec", "crowdsec-firewall-bouncer", "tuxwall-devicewatch", "tuxwall", "nginx")
_RELOAD_UNITS = ("tuxwall", "unbound", "kea-dhcp4-server", "nginx", "suricata")
_ROR_UNITS = ("kea-dhcp4-server", "unbound", "nginx")

SYSTEMCTL = "/usr/bin/systemctl"
JOURNALCTL = "/usr/bin/journalctl"
PYTHON3 = "/usr/bin/python3"

# every absolute path a sudoers line may name, with what provides it
COMMAND_PATHS = {
    DIAG: "tuxwall (this package)",
    "/usr/local/sbin/tuxwall-sqm.sh": "tuxwall (this package)",
    "/usr/local/sbin/tuxwall-tripwire": "tuxwall (this package)",
    "/usr/local/sbin/tuxwall-tls": "tuxwall (this package)",
    "/var/www/html/includes/quarantine.py": "tuxwall (this package)",
    "/var/www/html/includes/canary_egress.py": "tuxwall (this package)",
    PYTHON3: "python3",
    "/usr/sbin/unbound-checkconf": "unbound",
    "/usr/sbin/nginx": "nginx",
    "/usr/sbin/kea-dhcp4": "kea-dhcp4-server",
    "/usr/sbin/iptables-save": "iptables",
    "/usr/sbin/nft": "nftables",
    SYSTEMCTL: "systemd",
    JOURNALCTL: "systemd",
    "/usr/sbin/ufw": "ufw",
    "/usr/sbin/ip": "iproute2",
    "/usr/bin/ss": "iproute2",
    "/usr/bin/df": "coreutils",
    "/usr/bin/free": "procps",
    "/usr/bin/uptime": "procps",
    "/usr/bin/ls": "coreutils",
    "/usr/sbin/unbound-control": "unbound",
    "/usr/bin/cscli": "crowdsec",
    "/usr/bin/wg": "wireguard-tools",
}


class Cmd:
    __slots__ = ("argv", "effect", "group", "note")

    def __init__(self, argv, effect, group, note=""):
        self.argv, self.effect, self.group, self.note = tuple(argv), effect, group, note

    @property
    def sudoers(self):
        """The sudoers form: absolute path + exact arguments ("" = none)."""
        return " ".join(self.argv) if len(self.argv) > 1 else self.argv[0] + ' ""'

    @property
    def display(self):
        """What the assistant types: sudo + command name + arguments."""
        return "sudo " + " ".join((os.path.basename(self.argv[0]),) + self.argv[1:])

    @property
    def display_full(self):
        return "sudo " + " ".join(self.argv)


def service_units(includes=INCLUDES):
    """Unit names `tuxwall-diag service` accepts: the essential list of
    core_services.py (+ the ssh.service stand-in), services without their
    .service suffix, sockets and timers with it. Fixed order."""
    cs = _core_services(includes)
    out = []
    for e in cs.ENTRIES:
        for u in (e.unit, e.alt):
            if not u:
                continue
            name = u[:-len(".service")] if u.endswith(".service") else u
            if name not in out:
                out.append(name)
    return tuple(out)


def _core_services(includes=INCLUDES):
    import importlib
    sys.dont_write_bytecode = True    # postinst/root: no __pycache__ in the web root
    for d in includes:
        if os.path.isfile(os.path.join(d, "core_services.py")):
            if d not in sys.path:
                sys.path.insert(0, d)
            break
    return importlib.import_module("core_services")


def commands(units=None):
    """The full ordered list of Cmd."""
    units = service_units() if units is None else units
    out = []
    for sub, note in DIAG_SUBS:
        out.append(Cmd((DIAG, sub), "allow", "diag", note))
    for sub in LOG_SUBS:
        out.append(Cmd((DIAG, sub, "-n", str(MORE_LINES)), "allow", "diag", "more log lines"))
    for u in units:
        out.append(Cmd((DIAG, "service", u), "allow", "diag", "status + recent journal of one service"))
    for u in units:
        out.append(Cmd((DIAG, "service", u, "-n", str(MORE_LINES)), "allow", "diag", "more journal lines"))
    for u in _STATUS_UNITS:
        out.append(Cmd((SYSTEMCTL, "status", u), "allow", "read"))
    for u in _ACTIVE_UNITS:
        out.append(Cmd((SYSTEMCTL, "is-active", u), "allow", "read"))
    for u in _JOURNAL_UNITS:
        out.append(Cmd((JOURNALCTL, "-u", u), "allow", "read"))
    for u in _JOURNAL_UNITS:
        out.append(Cmd((JOURNALCTL, "--no-pager", "-u", u), "allow", "read"))
    for argv in (("/usr/sbin/ufw", "status"), ("/usr/sbin/ufw", "status", "numbered"),
                 ("/usr/sbin/ufw", "status", "verbose"), ("/usr/sbin/ip", "addr"), ("/usr/sbin/ip", "route"),
                 ("/usr/sbin/ip", "-s", "link"), ("/usr/sbin/ip", "-6", "route"), ("/usr/sbin/ip", "rule"),
                 ("/usr/sbin/ip", "neigh"), ("/usr/bin/ss",), ("/usr/bin/ss", "-tulpn"), ("/usr/bin/df",),
                 ("/usr/bin/free",), ("/usr/bin/uptime",), ("/usr/bin/ls", "/var/log"),
                 ("/usr/bin/ls", "/var/log/suricata"), ("/usr/sbin/unbound-control", "status"),
                 ("/usr/sbin/unbound-control", "stats_noreset"), ("/usr/bin/cscli", "decisions", "list"),
                 ("/usr/bin/cscli", "alerts", "list"), ("/usr/bin/wg", "show"),
                 ("/usr/local/sbin/tuxwall-sqm.sh", "--dry-run"),
                 # config tests and TuxWall status commands the skills and the
                 # context playbooks use (read-only)
                 ("/usr/sbin/unbound-checkconf",), ("/usr/sbin/nginx", "-t"),
                 ("/usr/sbin/kea-dhcp4", "-t", "/etc/kea/kea-dhcp4.conf"), ("/usr/sbin/iptables-save",),
                 ("/usr/sbin/nft", "list", "tables"), ("/usr/sbin/nft", "list", "table", "inet", "tuxwall_quarantine"),
                 ("/usr/local/sbin/tuxwall-tripwire", "status"), ("/usr/local/sbin/tuxwall-tripwire", "health"),
                 ("/usr/local/sbin/tuxwall-tripwire", "recovery-status"),
                 ("/usr/local/sbin/tuxwall-tripwire", "history", "--limit", "20"),
                 ("/usr/local/sbin/tuxwall-tls", "status"),
                 (PYTHON3, "/var/www/html/includes/quarantine.py", "status"),
                 (PYTHON3, "/var/www/html/includes/canary_egress.py", "--check")):
        out.append(Cmd(argv, "allow", "read"))
    for u in RESTART_UNITS:
        out.append(Cmd((SYSTEMCTL, "restart", u), "ask", "repair"))
    for u in _RELOAD_UNITS:
        out.append(Cmd((SYSTEMCTL, "reload", u), "ask", "ops"))
    for u in _ROR_UNITS:
        out.append(Cmd((SYSTEMCTL, "reload-or-restart", u), "ask", "ops"))
    out.append(Cmd((SYSTEMCTL, "daemon-reload"), "ask", "ops"))
    out.append(Cmd(("/usr/local/sbin/tuxwall-sqm.sh",), "ask", "ops", "re-apply traffic shaping"))
    return out


# ── sudoers ────────────────────────────────────────────────────────────────
SUDOERS_MARK = "# tuxwall-agent-sudoers sha256:"
_ALIASES = (("diag", "TUXWALL_DIAG"), ("read", "TUXWALL_READ"), ("repair", "TUXWALL_REPAIR"), ("ops", "TUXWALL_OPS"))
# setup-opencode-agent.sh's heredoc up to 3.4.1 (sha256 of the whole file)
LEGACY_SUDOERS = (
    "6253bf41a1904facec1c395004fe1a211dfb08e482866e68ab2b266fb4b192a2",   # 3.2.2 - 3.4.1
    "9a7b4bf024797e0534f84fbfd5e3d31ee49834013e7d5581d7e7d91e08d6ae62",   # 2.7.2 - 3.0.x
    "8afcdb04f06cff9cf2f8c3cee366d32c5c7298f2e4bbd52af79b03eb89c31eb3",   # 2.5.5
)


def sudoers_body(cmds=None):
    cmds = commands() if cmds is None else cmds
    lines = []
    for group, alias in _ALIASES:
        items = [c.sudoers for c in cmds if c.group == group]
        lines.append("Cmnd_Alias %s = \\" % alias)
        for i, s in enumerate(items):
            lines.append("    %s%s" % (s, ", \\" if i < len(items) - 1 else ""))
    lines.append("%s ALL=(root) NOPASSWD: %s" % (AGENT_USER, ", ".join(a for _g, a in _ALIASES)))
    return "\n".join(lines) + "\n"


def sudoers_text(cmds=None):
    body = sudoers_body(cmds)
    head = ("# /etc/sudoers.d/tuxwall-agent - what the TuxWall AI assistant may run with sudo.\n"
            "# Generated by /usr/local/lib/tuxwall/agent_commands.py; package upgrades rewrite\n"
            "# it while it is unchanged. Edited -> upgrades leave it alone (put local\n"
            "# additions into another file in /etc/sudoers.d instead).\n"
            "# sudo-rs matches arguments exactly: each allowed command line is listed;\n"
            "# \"\" = the command without any arguments.\n")
    return head + SUDOERS_MARK + hashlib.sha256(body.encode()).hexdigest() + "\n" + body


def sudoers_owner(text):
    """'tuxwall' when TuxWall wrote this text unchanged, else 'owner'."""
    if hashlib.sha256(text.encode()).hexdigest() in LEGACY_SUDOERS:
        return "tuxwall"
    head, sep, body = text.partition("\n" + SUDOERS_MARK)
    if sep:
        digest, nl, rest = body.partition("\n")
        if nl and hashlib.sha256(rest.encode()).hexdigest() == digest.strip():
            return "tuxwall"
    return "owner"


def _visudo_ok(visudo, path):
    try:
        p = subprocess.run([visudo, "-cf", path], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    return p.returncode == 0, (p.stderr or p.stdout).strip()[-300:]


def _visudo_all(visudo):
    try:
        p = subprocess.run([visudo, "-c"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    return p.returncode == 0, (p.stderr or p.stdout).strip()[-300:]


def _backup(path, backup_dir, name):
    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    dst = os.path.join(backup_dir, "%s.%s" % (name, time.strftime("%Y%m%d-%H%M%S")))
    with open(path, "rb") as f:
        data = f.read()
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return dst


def sudoers_install(path=SUDOERS, force=False, check=False, visudo=VISUDO, backup_dir=BACKUP_DIR,
                    text=None, full_check=True):
    """-> (rc, message)."""
    new = sudoers_text() if text is None else text
    try:
        with open(path) as f:
            cur = f.read()
    except FileNotFoundError:
        cur = None
    except OSError as exc:
        return RC_ERROR, "cannot read %s (%s)" % (path, exc)
    if cur == new:
        return RC_NOTHING, "%s is current" % path
    if cur is None and not force:
        return RC_NOTHING, "%s absent (AI assistant not set up) - nothing to do" % path
    if cur is not None and sudoers_owner(cur) != "tuxwall" and not force:
        return RC_LEFT, ("%s was edited - left as it is; the generated version: "
                         "python3 /usr/local/lib/tuxwall/agent_commands.py sudoers" % path)
    if check:
        return RC_WRITTEN, "would write %s" % path
    d = os.path.dirname(os.path.dirname(path)) or "/"     # /etc: same filesystem, outside sudoers.d
    fd, tmp = tempfile.mkstemp(prefix=".tuxwall-agent-sudoers.", dir=d)
    backup = None
    try:
        os.fchmod(fd, 0o440)
        with os.fdopen(fd, "w") as f:
            f.write(new)
        ok, err = _visudo_ok(visudo, tmp)
        if not ok:
            return RC_ERROR, "generated sudoers rejected by visudo (%s) - %s unchanged" % (err, path)
        if cur is not None:
            backup = _backup(path, backup_dir, "sudoers-tuxwall-agent")
        if os.geteuid() == 0:
            os.chown(tmp, 0, 0)
        os.replace(tmp, path)
        tmp = None
        if full_check:
            ok, err = _visudo_all(visudo)
            if not ok:
                if backup:
                    with open(backup) as f:
                        _write_file(path, f.read(), 0o440)
                else:
                    os.unlink(path)
                return RC_ERROR, "sudo configuration check failed after the update (%s) - previous state back" % err
    except OSError as exc:
        return RC_ERROR, "could not write %s (%s)" % (path, exc)
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return RC_WRITTEN, "%s updated%s" % (path, " (previous: %s)" % backup if backup else "")


def _write_file(path, data, mode, uid=None, gid=None):
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", dir=d)
    try:
        os.fchmod(fd, mode)
        if uid is not None:
            os.fchown(fd, uid, gid)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ── opencode permission rules ──────────────────────────────────────────────
def permission_rules(cmds=None):
    """Shell rules for every sudo line (+ the full-path form of the
    /usr/local helpers). Placed where the old sudo rules were."""
    cmds = commands() if cmds is None else cmds
    out = []
    for c in cmds:
        forms = [c.display]
        if c.argv[0].startswith("/usr/local/"):
            forms.append(c.display_full)
        for res in forms:
            out.append({"action": "shell", "resource": res, "effect": c.effect})
    return out


def apply_permissions(rules, generated=None):
    """Replace every shell rule whose resource starts with "sudo " by the
    generated ones (at the place of the first); everything else stays."""
    generated = permission_rules() if generated is None else generated
    out, placed = [], False
    for r in rules:
        if isinstance(r, dict) and r.get("action") == "shell" and str(r.get("resource", "")).startswith("sudo "):
            if not placed:
                out.extend(generated)
                placed = True
            continue
        out.append(r)
    if not placed:
        # after the catch-all, before the trailing deny rules
        idx = len(out)
        while idx and isinstance(out[idx - 1], dict) and out[idx - 1].get("effect") == "deny":
            idx -= 1
        out[idx:idx] = generated
    return out


def _canon(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# permission blocks TuxWall shipped in opencode.json up to 3.4.1 (V1
# "permission" objects and V2 "permissions" lists; _canon of each)
KNOWN_PERMISSION_BLOCKS = (
    "eba7e65435a09d3e0ea8b8a33ac06f2c00e66d406cb114899fec4e7b461e8321",
    "2a3ff05cce75ee77aafe386d76c951ad88278b3714125ac1a240d2266fa34cf5",
    "0042712bf7eb32216bfcc928a5574c2f5aeaacbef1677869a382b0a544957825",
    "d06b35f4f6e3e7b5ad7375acf5e5bed632f29e21bc2736934e74a551704443d3",
    "f4078f16c5853161aed483b00b54e96ea4e08ac3d17efc5e0b8ce0cbd2371563",
    "2fbcc310ed086f6d8398f3167c618820371cf3bf3a1670d0e17aae32937b8940",
    "1fc573dc9a118a4e6fdcda8a9aa77dcaf8649465b87f8f8b3aec78be18fff5b2",
    "0fe9641d856cd95fd9c8a53890a935d008634f3a95307f3e85cfda562e8cd724",
    "49cd9b7b697b7cfc5670994b8e58805062f60de5a0c1b81a4aabf8d1242db55e",
)


def update_global_config(path, shipped_rules):
    """The agent's ~/.config/opencode/opencode.json: setup-opencode-agent.sh
    copied TuxWall's config there. Its permission block is replaced by the
    shipped one ONLY when it is a block TuxWall shipped (V1 "permission" or
    V2 "permissions", unchanged); model, providers and every other key stay.
    -> (rc, message, new_text or None)."""
    try:
        with open(path, encoding="utf-8") as f:
            raw = f.read()
    except FileNotFoundError:
        return RC_NOTHING, "%s absent - nothing to do" % path, None
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            raise ValueError("not a JSON object")
    except ValueError as exc:
        return RC_LEFT, "%s is not plain JSON (%s) - left as it is" % (path, exc), None
    if doc.get("permissions") == shipped_rules and "permission" not in doc:
        return RC_NOTHING, "%s permissions are current" % path, None
    known = set(KNOWN_PERMISSION_BLOCKS)
    owned = [k for k in ("permission", "permissions") if k in doc]
    if not owned:
        return RC_LEFT, "%s has no permission block - left as it is" % path, None
    for k in owned:
        if _canon(doc[k]) not in known and doc[k] != shipped_rules:
            return RC_LEFT, "%s: its %s block was edited - left as it is" % (path, k), None
    new = {}
    for k, v in doc.items():       # the new block where the old one was
        if k in ("permission", "permissions"):
            if "permissions" not in new:
                new["permissions"] = shipped_rules
            continue
        new[k] = v
    return RC_WRITTEN, "%s: permission block updated (model, providers and other settings kept)" % path, \
        json.dumps(new, indent=2, ensure_ascii=False) + "\n"


# ── AGENTS.md ──────────────────────────────────────────────────────────────
MD_BEGIN = "<!-- tuxwall:agent-commands begin - generated from agent_commands.py; upgrades replace this section -->"
MD_END = "<!-- tuxwall:agent-commands end -->"
# /usr/share/tuxwall/AGENTS.md as shipped up to 3.4.1 (sha256): a copy that
# is byte-identical is replaced whole by the new one
KNOWN_AGENTS_MD = (
    "2ba9aac5bb740dd7bc1def1a9a9aabdcd30f8d916a65155a802d70e01635f6b6",
    "4854338c352ae0396fc6b1cd794387190a8678a4f5d768bc274bbc5696754734",
    "9186147ec0f554b0089a88ff8a2793fd0e306ed0a4805e7c6e3b3901283efa6b",
    "ea5d71fdf262584f4c9fe19eaf92681ac916ff820dba24c78419f06c8956e0e8",
    "f9743fa9e2dad7b1758b1f256bc0d774a7f78bc96878f2f7b885382b1fecdfb0",
    "4aca5b1192c1cd97ad2137655f2648e7496c81510925b88998e26f2ca26683a1",
    # 3.4.2-3.4.4 and 3.5.0-3.5.2
    "1d68c08c96d5f8be712760925f264cbbae1729a462362eb2c64f35fb2eb45981",
    "884ab69f0c8695e716b33a89605981bd027cbc904fc96be23ebe120792890dd4",
)
# 3.5.3: "Reading the data correctly" - added to owner-edited copies once
# (before the command section, else at the end) when its heading is absent
READING_HEAD = "## Reading the data correctly"
# TuxWall-written paragraphs of older AGENTS.md versions that told the
# assistant to run commands sudo refuses. In an owner-edited copy they are
# replaced only where they appear byte for byte.
NAT_NEW = ("- LAN NAT masquerade is owned by tuxwall-nat.service. After a reboot or\n"
           "  any IPv4 outage run `sudo tuxwall-diag nat`; \"MASQUERADE on <wan>:\n"
           "  missing\" -> ask the owner, then `sudo systemctl restart tuxwall-nat`\n"
           "  (a missing rule after boot has caused LAN IPv4 outages).\n")
_NAT_OLD_HEAD = ("- LAN NAT masquerade is owned by tuxwall-nat.service. After a reboot or\n"
                 "  any IPv4 outage check `sudo iptables -t nat -S POSTROUTING` for\n"
                 "  `-o <wan> -j MASQUERADE`; missing -> `sudo systemctl restart tuxwall-nat`\n")
STALE_PARAGRAPHS = (
    (_NAT_OLD_HEAD + "  (a missing rule after boot has caused LAN IPv4 outages).\n", NAT_NEW),
    (_NAT_OLD_HEAD + "  (a missing rule after boot has caused a LAN IPv4 outage).\n", NAT_NEW),
)
_PREAPPROVED_OLD = ("## Useful read-only commands (pre-approved)\n\n"
                    "`systemctl status/is-active *`, `journalctl *`, `ufw status`, `ip *`,\n"
                    "`ss *`, `cat /var/log/*`, `tail/head/grep/ls`, `df`, `free`, `uptime`,\n"
                    "`unbound-control status`, `unbound-control stats_noreset`,\n"
                    "`cscli decisions list`, `cscli alerts list`, `wg show`\n\n"
                    "Everything else defaults to ask — that is by design, not a malfunction.\n"
                    "Batch related changes into one command and say what it does before running.\n")


def agents_md_section(cmds=None, units=None):
    units = service_units() if units is None else units
    cmds = commands(units) if cmds is None else cmds
    by = {}
    for c in cmds:
        by.setdefault(c.group, []).append(c)
    L = [MD_BEGIN, "## Commands you may run with sudo (exact lines only)", "",
         "sudo on this router accepts ONLY the exact command lines below (sudo-rs:",
         "no wildcards, no extra options - `sudo systemctl status unbound --no-pager`",
         "is refused while `sudo systemctl status unbound` works). Any other sudo",
         "command is refused by design: tell the owner the exact command and why",
         "instead of trying variants. Without sudo, the commands of the shell",
         "allowlist (`systemctl status *`, `journalctl *`, `ip *`, `ss -tulpn`, ...) run",
         "as your own user.", "",
         "Diagnostics - read-only, secrets hidden, no approval needed. Use them",
         "first in any outage:"]
    for sub, note in DIAG_SUBS:
        L += _bullet("`sudo tuxwall-diag %s` - %s" % (sub, note))
    L += _bullet("`sudo tuxwall-diag service <unit>` - status + last 50 journal lines of one essential "
                 "service; `sudo tuxwall-diag service <unit> -n %d` for more. <unit> is one of:" % MORE_LINES)
    line = " "
    for u in units:
        if len(line) + len(u) + 2 > 76:
            L.append(line.rstrip())
            line = " "
        line += " " + u + ","
    L.append(line.rstrip(","))
    L += _bullet("More log lines: " + ", ".join("`sudo tuxwall-diag %s -n %d`" % (s, MORE_LINES) for s in LOG_SUBS))
    L += ["", "Other read-only lines (no approval needed):"]
    read = by.get("read", [])
    groups = {}
    for c in read:
        key = " ".join(c.display.split()[:3]) if c.argv[0] in (SYSTEMCTL,) else None
        if key:
            groups.setdefault(key, []).append(c.argv[-1])
    for key, us in groups.items():
        L += _bullet("`%s <unit>` - %s" % (key, ", ".join(us)))
    jn = [c.argv[-1] for c in read if c.argv[0] == JOURNALCTL and c.argv[1] == "-u"]
    L += _bullet("`sudo journalctl -u <unit>` and `sudo journalctl --no-pager -u <unit>` - " + ", ".join(jn))
    rest = [c for c in read if c.argv[0] not in (SYSTEMCTL, JOURNALCTL)]
    L += _bullet(", ".join("`%s`" % c.display for c in rest))
    L += ["", "Repairs - ask the owner first; each runs only after the owner approves it in",
          "the chat:"]
    L += _bullet(", ".join("`%s`" % c.display for c in by.get("repair", [])))
    L += _bullet(", ".join("`%s`" % c.display for c in by.get("ops", [])))
    L += ["", "Outage first steps:",
          "- LAN has no IPv4 internet (router itself pings out, or IPv6 still works):",
          "  `sudo tuxwall-diag nat`. \"MASQUERADE on <wan>: missing\" -> ask, then",
          "  `sudo systemctl restart tuxwall-nat`, then `sudo tuxwall-diag nat` again.",
          "- Devices get no address: `sudo tuxwall-diag kea`. \"no socket on <iface>\"",
          "  -> ask, then `sudo systemctl restart kea-dhcp4-server`; check again.",
          "- Names do not resolve: `sudo tuxwall-diag unbound`; a failing test query ->",
          "  ask, then `sudo systemctl restart unbound`.",
          "- Anything else: `sudo tuxwall-diag health`, then",
          "  `sudo tuxwall-diag service <unit>`.",
          "Never print secrets: tuxwall-diag hides them; do not try to read key,",
          "token or password files another way.",
          MD_END]
    return "\n".join(L) + "\n"


def _bullet(text):
    """A markdown bullet wrapped at 78 columns (a code span is never split)."""
    lines, cur = [], ""
    for w in re.findall(r"`[^`]*`\S*|\S+", text):
        if cur and len(cur) + 1 + len(w) > 76:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w) if cur else w
    lines.append(cur)
    return ["- " + lines[0]] + ["  " + x for x in lines[1:]]


def splice_section(text, section):
    """Replace the marked section of text (None when it has no markers)."""
    a = text.find(MD_BEGIN)
    b = text.find(MD_END)
    if a < 0 or b < a:
        return None
    end = b + len(MD_END)
    if text[end:end + 1] == "\n":
        end += 1
    return text[:a] + section + text[end:]


def render_agents_md(template_text, section=None):
    """The shipped AGENTS.md: the template with its marked section regenerated."""
    out = splice_section(template_text, agents_md_section() if section is None else section)
    if out is None:
        raise ValueError("AGENTS.md template has no tuxwall:agent-commands markers")
    return out


def _add_reading(cur, shipped):
    """cur with the shipped "Reading the data correctly" section added when
    cur has none (owner-edited copies keep their own text otherwise)."""
    a = shipped.find(READING_HEAD)
    if a < 0 or READING_HEAD in cur:
        return cur
    b = shipped.find("\n## ", a + 1)
    c = shipped.find(MD_BEGIN, a + 1)
    end = min(x for x in (b, c, len(shipped)) if x >= 0)
    block = shipped[a:end].rstrip("\n") + "\n\n"
    m = cur.find(MD_BEGIN)
    if m < 0:
        return cur.rstrip("\n") + "\n\n" + block.rstrip("\n") + "\n"
    return cur[:m] + block + cur[m:]


def update_agents_md(cur, shipped):
    """-> (rc, message, new_text or None) for the agent's loaded AGENTS.md.
    Missing -> the shipped copy; a shipped copy (any version) -> the new
    one; marked section -> only that section; owner-edited without markers
    -> the stale TuxWall paragraphs that appear verbatim are replaced and
    the old command list becomes the marked section (or the section is
    appended); the owner's text stays."""
    if cur is None:
        return RC_WRITTEN, "installed", shipped
    if cur == shipped:
        return RC_NOTHING, "current", None
    if hashlib.sha256(cur.encode()).hexdigest() in KNOWN_AGENTS_MD:
        return RC_WRITTEN, "replaced (it was an unedited earlier TuxWall copy)", shipped
    orig = cur
    a, b = shipped.find(MD_BEGIN), shipped.find(MD_END)
    section = shipped[a:b + len(MD_END)] + "\n"
    cur = _add_reading(cur, shipped)
    spliced = splice_section(cur, section)
    if spliced is not None:
        if spliced == orig:
            return RC_NOTHING, "command section current (your own edits kept)", None
        return RC_WRITTEN, "command section updated (your own edits kept)", spliced
    new = cur
    for old, repl in STALE_PARAGRAPHS:
        new = new.replace(old, repl)
    if _PREAPPROVED_OLD in new:
        new = new.replace(_PREAPPROVED_OLD, section)
        how = "the old command list replaced by the new section"
    else:
        new = new.rstrip("\n") + "\n\n" + section
        how = "the new command section appended"
    return RC_WRITTEN, ("has your own edits (kept); %s; compare with %s" % (how, SHIPPED_AGENTS_MD)), new


def agent_files(home="/home/" + AGENT_USER, user=AGENT_USER, agents_md=SHIPPED_AGENTS_MD,
                default_config=SHIPPED_CONFIG, backup_dir=BACKUP_DIR, check=False):
    """postinst: AGENTS.md + global opencode.json of the agent. -> (rc, [messages])."""
    import pwd
    try:
        pw = pwd.getpwnam(user)
        uid, gid = pw.pw_uid, pw.pw_gid
    except KeyError:
        return RC_NOTHING, ["agent user %s absent - nothing to do" % user]
    cfg = os.path.join(home, ".config", "opencode")
    if not os.path.isdir(cfg):
        return RC_NOTHING, ["%s absent - nothing to do" % cfg]
    msgs, rc = [], RC_NOTHING
    root = os.geteuid() == 0
    # AGENTS.md
    try:
        with open(agents_md, encoding="utf-8") as f:
            shipped = f.read()
        md = os.path.join(cfg, "AGENTS.md")
        try:
            with open(md, encoding="utf-8") as f:
                cur = f.read()
        except FileNotFoundError:
            cur = None
        r, msg, new = update_agents_md(cur, shipped)
        if r == RC_WRITTEN and not check:
            mode = 0o644
            if cur is not None:
                mode = os.stat(md).st_mode & 0o777
                bak = _backup(md, backup_dir, "agent-AGENTS.md")
                msg += " (previous: %s)" % bak
            _write_file(md, new, mode, uid if root else None, gid)
        if r == RC_WRITTEN:
            rc = RC_WRITTEN
        msgs.append("AGENTS.md: " + msg)
    except OSError as exc:
        msgs.append("AGENTS.md: not updated (%s)" % exc)
    # global opencode.json
    try:
        with open(default_config, encoding="utf-8") as f:
            rules = json.load(f).get("permissions")
        oc = os.path.join(cfg, "opencode.json")
        r, msg, new = update_global_config(oc, rules)
        if r == RC_WRITTEN and not check:
            mode = os.stat(oc).st_mode & 0o777
            bak = _backup(oc, backup_dir, "agent-opencode.json")
            msg += " (previous: %s)" % bak
            _write_file(oc, new, mode, uid if root else None, gid)
        if r == RC_WRITTEN:
            rc = RC_WRITTEN
        elif r == RC_LEFT and rc == RC_NOTHING:
            rc = RC_LEFT
        msgs.append("opencode.json: " + msg)
    except (OSError, ValueError) as exc:
        msgs.append("opencode.json: not updated (%s)" % exc)
    return rc, msgs


def _opt(args, name, default):
    if name in args:
        i = args.index(name)
        val = args[i + 1]
        del args[i:i + 2]
        return val
    return default


def main(argv):
    args = list(argv)
    if not args:
        print(__doc__)
        return 2
    cmd = args.pop(0)
    if cmd == "sudoers":
        sys.stdout.write(sudoers_text())
        return 0
    if cmd == "permissions":
        print(json.dumps(permission_rules(), indent=2))
        return 0
    if cmd == "agents-md":
        sys.stdout.write(agents_md_section())
        return 0
    if cmd == "sudoers-install":
        force = "--force" in args
        check = "--check" in args
        rc, msg = sudoers_install(_opt(args, "--path", SUDOERS), force=force, check=check,
                                  visudo=_opt(args, "--visudo", VISUDO),
                                  backup_dir=_opt(args, "--backup-dir", BACKUP_DIR))
        print(msg)
        return rc
    if cmd == "agent-files":
        check = "--check" in args
        rc, msgs = agent_files(_opt(args, "--home", "/home/" + AGENT_USER), _opt(args, "--user", AGENT_USER),
                               _opt(args, "--agents-md", SHIPPED_AGENTS_MD),
                               _opt(args, "--default-config", SHIPPED_CONFIG),
                               _opt(args, "--backup-dir", BACKUP_DIR), check)
        for m in msgs:
            print(m)
        return rc
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
