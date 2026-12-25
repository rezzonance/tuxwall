#!/usr/bin/env python3
"""Built .deb listing: files 3.3.5 moved into the package (and the 3.3.6
HTTPS helper/units, the 3.3.7 device-monitoring engine/units, the first-boot wizard,
the 3.4.0 boot-race sysctl file, drop-ins and wait-lan helper) are there with
the right modes, files it moved out and
generated per-router files (HTTPS snippet, settings, keys) are absent.

    python3 tools/deb_contents_check.py tuxwall_X_all.deb

CI builds the package exactly like .github/workflows/apt.yml and runs this
plus `tools/stray_files_check.py --deb`.
"""
import glob
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PASS = FAIL = 0


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


REQUIRED = {
    # path: mode string as dpkg-deb -c prints it
    "./usr/local/sbin/tuxwall-sqm.sh": "-rwxr-xr-x",
    "./usr/local/lib/tuxwall/opencode_config.py": "-rwxr-xr-x",
    "./usr/local/lib/tuxwall/wan.sh": "-rwxr-xr-x",           # sourced by postinst / nat-ensure / tune-suricata (3.6.0); 755 like the dir
    "./usr/share/doc/tuxwall/copyright": "-rw-r--r--",       # DEP-5, AGPL-3.0-only + plugin exception (3.6.0)
    "./usr/lib/systemd/system/tuxwall-agent.service.d/20-local-config.conf": "-rw-r--r--",
    "./usr/lib/systemd/system/tuxwall-agent.service.d/10-installed.conf": "-rw-r--r--",
    "./usr/share/tuxwall/opencode.default.json": "-rw-r--r--",
    "./usr/share/tuxwall/rsyslog/45-tuxwall-unbound.conf": "-rw-r--r--",
    "./etc/tuxwall/opencode.json": "-rw-r--r--",
    "./etc/systemd/system/tuxwall-sqm.service": "-rw-r--r--",
    "./usr/local/share/tuxwall/scripts/setup-opencode-agent.sh": "-rwxr-xr-x",
    "./var/www/html/includes/api_server.py": None,
    "./var/www/html/includes/sqm.py": None,             # Traffic Shaping, out of api_server.py (3.6.0)
    "./var/www/html/includes/sysupdate.py": None,       # System Updates: detached apt runner (3.6.5)
    "./var/www/html/scripts/sysupdate.js": None,
    "./var/www/html/includes/plugin_host.py": None,     # plugin host, out of api_server.py (3.6.0)
    "./var/www/html/includes/deception.py": None,       # deception layer, out of api_server.py (3.6.0)
    "./var/www/html/includes/community.py": None,       # community (tuxwall.org), out of api_server.py (3.6.0)
    "./var/www/html/includes/firewall.py": None,        # firewall (ufw), out of api_server.py (3.6.0)
    "./var/www/html/includes/crowdsec.py": None,        # CrowdSec (panel, bans, banlist, allowlists), out of api_server.py (3.6.0)
    "./var/www/html/includes/wireguard.py": None,       # WireGuard, out of api_server.py (3.6.0)
    "./var/www/html/includes/tripwire_api.py": None,    # tripwire dashboard glue, out of api_server.py (3.6.0)
    "./var/www/html/includes/integrity.py": None,       # AIDE file integrity, out of api_server.py (3.6.0)
    "./var/www/html/includes/ids.py": None,             # Suricata/Zeek views + ban evidence, out of api_server.py (3.6.0)
    "./var/www/html/includes/dnsfilter.py": None,       # blocklists, client bans, RPZ, out of api_server.py (3.6.0)
    "./var/www/html/includes/bandwidth.py": None,       # bandwidth monitors + Top Downloaders, out of api_server.py (3.6.0)
    "./var/www/html/includes/security_feed.py": None,   # attack map + Hits over time, out of api_server.py (3.6.0)
    "./var/www/html/includes/devices_api.py": None,     # device views, quarantine, device alerts, out of api_server.py (3.6.0)
    "./var/www/html/includes/alerts_glue.py": None,     # incidents, alert config/types, incident checks, out of api_server.py (3.6.0)
    "./var/www/html/includes/ai_assist.py": None,       # LLM settings, AI chat + threat summary, out of api_server.py (3.6.0)
    "./var/www/html/includes/monitors.py": None,        # system / latency / insights monitors, out of api_server.py (3.6.0)
    "./var/www/html/includes/agent_proxy.py": None,     # opencode agent config + proxy (Handler mixin), out of api_server.py (3.6.0)
    "./var/www/html/includes/wan.py": None,             # the WAN lookups (3.6.0 step 3a)
    "./var/www/html/includes/dns_activity.py": None,    # Blocklists > Activity history (3.6.x)
    # dashboard HTTPS (3.3.6)
    "./usr/local/sbin/tuxwall-tls": "-rwxr-xr-x",
    "./etc/systemd/system/tuxwall-tls-renew.service": "-rw-r--r--",
    "./etc/systemd/system/tuxwall-tls-renew.timer": "-rw-r--r--",
    "./var/www/html/includes/https_tls.py": None,
    "./var/www/html/scripts/https-settings.js": None,
    # device monitoring (3.3.7)
    "./etc/systemd/system/tuxwall-devicewatch.service": "-rw-r--r--",
    "./etc/systemd/system/tuxwall-devicewatch-feeds.service": "-rw-r--r--",
    "./etc/systemd/system/tuxwall-devicewatch-feeds.timer": "-rw-r--r--",
    "./var/www/html/includes/devicewatch.py": None,
    "./var/www/html/includes/devicewatch_feeds.py": None,
    "./var/www/html/includes/devicewatch_guidance.py": None,
    "./var/www/html/includes/suricata_suppress.py": None,
    "./var/www/html/includes/svc_health.py": None,
    "./var/www/html/includes/quarantine.py": None,
    "./etc/systemd/system/tuxwall-quarantine.service": "-rw-r--r--",
    "./var/www/html/scripts/devices.js": None,
    # shared chart module (3.5.0)
    "./var/www/html/scripts/twchart.js": None,
    # device monitoring fixes (3.3.7): Zeek MAC logging, Suricata LAN capture
    "./usr/local/share/tuxwall/scripts/zeek-site-setup.sh": "-rwxr-xr-x",
    "./usr/local/share/tuxwall/scripts/tune-suricata.py": "-rw-r--r--",
    # first-boot setup wizard (netinstall / VM images; the unit is never enabled by the package)
    "./usr/local/sbin/tuxwall-setup": "-rwxr-xr-x",
    "./etc/systemd/system/tuxwall-setup@.service": "-rw-r--r--",
    # boot races (3.4.0): package files, not conffiles
    "./usr/lib/sysctl.d/60-tuxwall-nonlocal-bind.conf": "-rw-r--r--",
    "./usr/lib/systemd/system/nginx.service.d/10-tuxwall-boot.conf": "-rw-r--r--",
    "./usr/lib/systemd/system/unbound.service.d/10-tuxwall-boot.conf": "-rw-r--r--",
    "./usr/lib/systemd/system/kea-dhcp4-server.service.d/10-tuxwall-boot.conf": "-rw-r--r--",
    "./usr/lib/systemd/system/tuxwall-blocklist-update.service.d/10-tuxwall-boot.conf": "-rw-r--r--",
    "./usr/local/sbin/tuxwall-wait-lan": "-rwxr-xr-x",
    "./usr/share/tuxwall/unbound/tuxwall-freebind.conf": "-rw-r--r--",
    # honeypot library check + update (3.4.1): package files, not conffiles
    "./usr/local/share/tuxwall/scripts/canary-libs-update.py": "-rwxr-xr-x",
    # the OpenCanary config renderer (opencanary.service ExecStartPre): in the package from 3.6.0,
    # before only deploy-opencanary.sh installed it (a router could keep an old copy for months)
    "./usr/local/sbin/opencanary-render-conf": "-rwxr-xr-x",
    # the honeypot trap service (3.6.3): the unprivileged daemon the dashboard hands the trap sockets to
    "./usr/local/sbin/tuxwall-trap": "-rwxr-xr-x",
    "./etc/systemd/system/tuxwall-trap.service": "-rw-r--r--",
    # the OpenCanary deployment (3.7.x): shipped inactive (postinst never runs it), was scripts/opencanary/;
    # Security > Deception > Install canaries runs the deploy script (tools/canary_install_check.py)
    "./usr/local/share/tuxwall/scripts/opencanary/deploy-opencanary.sh": "-rwxr-xr-x",
    "./usr/local/share/tuxwall/scripts/opencanary/opencanary.conf.tmpl": "-rw-r--r--",
    "./usr/local/share/tuxwall/scripts/opencanary/opencanary.logrotate": "-rw-r--r--",
    "./usr/local/share/tuxwall/scripts/opencanary/opencanary.service": "-rw-r--r--",
    "./usr/local/share/tuxwall/scripts/opencanary/tuxwall_canary_handler.py": "-rw-r--r--",
    "./var/www/html/includes/canary_libs.py": None,
    # SSH over IPv6 + WAN blips (3.4.1)
    "./usr/local/sbin/tuxwall-sshd-listen": "-rwxr-xr-x",
    "./usr/local/sbin/tuxwall-wan-rs": "-rwxr-xr-x",
    "./usr/lib/networkd-dispatcher/routable.d/50-tuxwall-wan-rs": "-rwxr-xr-x",
    "./usr/lib/networkd-dispatcher/routable.d/50-tuxwall-wan-changed": "-rwxr-xr-x",   # wan.py wan_ipv4 cache stamp (3.6.0)
    "./var/www/html/includes/wan_watch.py": None,
    # Kea serves a LAN port that comes up later (3.4.3)
    "./usr/local/sbin/tuxwall-kea-iface": "-rwxr-xr-x",
    # IPv6 prefix delegation bookkeeping (3.5.3): package files, not conffiles
    "./usr/local/sbin/tuxwall-ipv6-pd": "-rwxr-xr-x",
    "./usr/lib/networkd-dispatcher/routable.d/50-tuxwall-ipv6-pd": "-rwxr-xr-x",
    "./usr/lib/systemd/system/tuxwall-ipv6-pd.service": "-rw-r--r--",
    "./usr/lib/systemd/system/tuxwall-ipv6-pd.timer": "-rw-r--r--",
    "./var/www/html/includes/ipv6_pd.py": None,
    "./var/www/html/includes/ipv6_takeover.py": None,   # the take-over wizard (3.5.3)
    "./usr/lib/networkd-dispatcher/routable.d/50-tuxwall-kea-iface": "-rwxr-xr-x",
    # Dynamic DNS (3.5.3)
    "./var/www/html/includes/ddns.py": None,
    "./etc/systemd/system/tuxwall-ddns.service": "-rw-r--r--",
    "./etc/systemd/system/tuxwall-ddns.timer": "-rw-r--r--",
    "./usr/lib/networkd-dispatcher/routable.d/50-tuxwall-ddns": "-rwxr-xr-x",
    "./etc/ppp/ip-up.d/50-tuxwall": "-rwxr-xr-x",   # PPPoE WAN up: the WAN hooks with IFACE=ppp0 + SQM (3.7.0)
    # WAN failover (3.6.4): the monitor (root helper), its unit (installed disabled), the dashboard module
    "./usr/local/sbin/tuxwall-wanmon": "-rwxr-xr-x",
    "./etc/systemd/system/tuxwall-wanmon.service": "-rw-r--r--",
    "./var/www/html/includes/wan_failover.py": None,
    # System > Alerts (3.4.2)
    "./var/www/html/includes/alert_history.py": None,
    "./var/www/html/includes/alert_types.py": None,
    # essential services list (3.4.2)
    "./var/www/html/includes/core_services.py": None,
    # AI assistant diagnostics + its one command list (3.4.2)
    "./usr/local/sbin/tuxwall-diag": "-rwxr-xr-x",
    "./usr/local/lib/tuxwall/agent_commands.py": "-rwxr-xr-x",
}
ABSENT = (
    "./etc/rsyslog.d/45-tuxwall-unbound.conf",   # postinst-owned since 3.3.5
    "./etc/ssh/sshd_config.d/60-tuxwall-listen.conf",  # generated by tuxwall-sshd-listen
    "./etc/systemd/network/",                    # WAN drop-in written by installer/postinst
    "./etc/tuxwall/opencode.local.json",         # the owner's file, never shipped
    "./etc/nginx/snippets/tuxwall-tls.conf",     # generated by tuxwall-tls
    "./etc/tuxwall/https.json",                  # the owner's HTTPS settings
    "./etc/tuxwall/tls/",                        # per-router CA + keys, generated on the box
    "./etc/tuxwall/devices/",                    # admin overlays + the abuse.ch key, written on the box
    "./var/lib/tuxwall/",                        # runtime state (device monitoring, feeds) never shipped
    "./etc/unbound/unbound.conf.d/tuxwall-freebind.conf",   # postinst-managed (unbound transaction)
    "./etc/sudoers.d/",                          # the agent's sudoers is generated on the box (agent_commands.py)
    # OpenCanary is installed only by Install canaries (3.7.x): the package never ships it active
    "./etc/systemd/system/opencanary.service",
    "./usr/lib/systemd/system/opencanary.service",
    "./etc/opencanaryd/",
    "./etc/logrotate.d/opencanary",
)


def main(argv):
    if len(argv) != 1:
        print(__doc__)
        return 2
    out = subprocess.run(["dpkg-deb", "-c", argv[0]], capture_output=True, text=True, check=True).stdout
    entries = {}
    for line in out.splitlines():
        parts = line.split(None, 5)
        if len(parts) == 6:
            entries[parts[5].split(" -> ")[0]] = (parts[0], parts[1])
    for path, mode in REQUIRED.items():
        got = entries.get(path)
        check(got is not None, "in the package: " + path)
        if got and mode:
            check(got[0] == mode, "{} mode {} (want {})".format(path, got[0], mode))
        if got:
            check(got[1] == "root/root", "{} owned root/root (got {})".format(path, got[1]))
    for path in ABSENT:
        check(path not in entries, "not in the package: " + path)
    # every Python module of the dashboard, not only the ones REQUIRED names (the api_server.py
    # split, 3.6.0, made new modules routine): the package has exactly the repo's www/includes/*.py
    repo_mods = {os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "www", "includes", "*.py"))}
    pre = "./var/www/html/includes/"
    deb_mods = {p[len(pre):] for p in entries if p.startswith(pre) and p.endswith(".py") and "/" not in p[len(pre):]}
    check(len(repo_mods) > 40, "found the repo's modules ({})".format(len(repo_mods)))
    check(not repo_mods - deb_mods, "every www/includes/*.py is in the package (missing: {})".format(sorted(repo_mods - deb_mods)))
    check(not deb_mods - repo_mods, "no module in the package that the repo does not have (extra: {})".format(sorted(deb_mods - repo_mods)))
    check(all(entries[pre + m][1] == "root/root" for m in deb_mods), "every module owned root/root")
    # the OpenCanary deployment (3.7.x): the package has exactly the repo's files (one source of truth)
    oc_rel = "usr/local/share/tuxwall/scripts/opencanary/"
    repo_oc = set(os.listdir(os.path.join(ROOT, "pkg", oc_rel))) - {"__pycache__"}
    deb_oc = {p[len("./" + oc_rel):] for p in entries if p.startswith("./" + oc_rel) and p != "./" + oc_rel}
    check(len(repo_oc) >= 5 and repo_oc == deb_oc,
          "the package ships exactly pkg/%s (repo %s, package %s)" % (oc_rel, sorted(repo_oc), sorted(deb_oc)))
    # the routable.d hooks need networkd-dispatcher (3.6.0: Recommends, the installer adds it too)
    hooks = [p for p in entries if p.startswith("./usr/lib/networkd-dispatcher/") and not p.endswith("/")]
    rec = subprocess.run(["dpkg-deb", "-f", argv[0], "Recommends"], capture_output=True, text=True).stdout
    check(not hooks or "networkd-dispatcher" in rec.replace(",", " ").split(),
          "ships %d networkd-dispatcher hooks and Recommends: networkd-dispatcher" % len(hooks))
    inst = open(os.path.join(ROOT, "tuxwall-install.sh")).read()
    pk = re.sub(r"#[^\n]*", "", inst.split("step_packages()", 1)[-1].split("}", 1)[0]).replace("(", " ").replace(")", " ").split()
    check("networkd-dispatcher" in pk, "the installer installs networkd-dispatcher (it skips Recommends)")
    # PPPoE (3.7.0): pppd must be there BEFORE the WAN switches to PPPoE (no internet to fetch it after)
    check("ppp" in rec.replace(",", " ").split() and "ppp" in pk,
          "Recommends: ppp and the installer installs it (PPPoE WAN)")
    conff = subprocess.run(["dpkg-deb", "-f", argv[0], "Package"], capture_output=True, text=True).stdout.strip()
    check(conff == "tuxwall", "package name tuxwall")
    ctl = subprocess.run(["dpkg-deb", "-I", argv[0], "conffiles"], capture_output=True, text=True).stdout.split()
    check("/etc/tuxwall/opencode.json" in ctl and "/etc/tuxwall/opencode.local.json" not in ctl,
          "conffiles: opencode.json yes, opencode.local.json no")
    check(all(u in ctl for u in ("/etc/systemd/system/tuxwall-devicewatch.service",
                                 "/etc/systemd/system/tuxwall-devicewatch-feeds.service",
                                 "/etc/systemd/system/tuxwall-devicewatch-feeds.timer")),
          "conffiles: the device-monitoring units")
    check("/etc/systemd/system/tuxwall-setup@.service" in ctl, "conffiles: the first-boot wizard unit")
    check(all(u in ctl for u in ("/etc/systemd/system/tuxwall-ddns.service", "/etc/systemd/system/tuxwall-ddns.timer")),
          "conffiles: the Dynamic DNS units")
    check("/etc/systemd/system/tuxwall-wanmon.service" in ctl, "conffiles: the WAN failover unit")
    check(not [e for e in entries if "tuxwall-wanmon" in e and (".wants/" in e or "sysctl.d" in e or "systemd/network" in e)],
          "WAN failover: nothing ships it enabled (no .wants link, no sysctl.d / networkd file)")
    check(all(c.startswith("/etc/") for c in ctl) and all("./" + c.lstrip("/") in entries for c in ctl),
          "every conffile is shipped under /etc")
    print("deb_contents_check: {} passed, {} failed".format(PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
