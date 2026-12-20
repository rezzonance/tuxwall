#!/bin/bash
###############################################################################
#  TuxWall - OpenCanary deployment (deception services)
#  ----------------------------------------------------
#  Deploys the OpenCanary deception honeypot for tuxwall: WAN-IPv4-only
#  emulators (SSH 22, VNC 5900, MSSQL 1433, Redis 6379; the SNMP 161/udp
#  decoy was retired on 2026-11-19 - UDP evidence is spoofable) running as a
#  sandboxed system user, with its Slack-style webhook wired into the
#  tuxwall dashboard (any event with a global source IP that passes the
#  never-ban guard -> CrowdSec 1y ban + tuxwall.org community report, same
#  pipeline as the tarpit).
#
#  Shipped (inactive) in the tuxwall package under
#  /usr/local/share/tuxwall/scripts/opencanary/ together with the unit,
#  template, logrotate file and webhook handler; nothing runs it at package
#  install. Security > Deception > "Install canaries" runs it (admin only,
#  as root in the transient unit tuxwall-canary-install, no arguments), or
#  by hand:  sudo bash /usr/local/share/tuxwall/scripts/opencanary/deploy-opencanary.sh
#  The dashboard parses the "== n/6 <title> ==" lines and the "ERROR:" lines
#  (www/includes/deception.py CANARY_INSTALL_STEPS; tools/canary_install_check.py
#  keeps both in step).
#
#  DEPENDENCIES (all installed by this script, only when it runs):
#    apt:  python3-venv        - the canary runs from a venv at /opt/opencanary
#    pip:  opencanary          - NOT in the Ubuntu archives (PyPI only)
#    pip:  scapy               - only needed by the (retired) SNMP module;
#                                kept so re-enabling it needs no new install
#  Versions: pinned below (OPENCANARY_VERSION / SCAPY_VERSION), the ones the
#  project's own router runs. Their dependencies come from PyPI as resolved
#  at install time; Update honeypot libraries (canary-libs-update.py) keeps
#  them patched afterwards.
#
#  Hardening baked in (each learned the hard way - see git history):
#    - twistd runs as a dedicated opencanary system user, never root
#    - CAP_NET_BIND_SERVICE only (ports 22/161), ProtectSystem=strict,
#      ProtectHome, PrivateTmp, NoNewPrivileges
#    - AF_NETLINK allowed in RestrictAddressFamilies (scapy route lookups)
#    - config is root:opencanary 0640 (canary must read it; it embeds the
#      webhook token, so never world-readable), re-rendered from the
#      template at every start with the CURRENT WAN IPv4 (no hardcoding)
#    - device.listen_addr = WAN IPv4 only - the emulators are unreachable
#      from the LAN/WireGuard; sshd keeps 192.168.1.1/10.0.0.1:22
#    - firewall rules open ONLY for ports the canary actually bound
#      (bind-first, same invariant as the tarpit), IPv4 only (the canary
#      binds the WAN IPv4); the dashboard's canary watchdog closes them when
#      the canary stops and reopens them when it is back
#    - webhook handler with a timeout (tuxwall_canary_handler.py; the stock
#      SlackHandler posts without one, from the reactor thread)
#    - /etc/logrotate.d/opencanary (weekly / 20M, copytruncate)
#
#  Safe to re-run. A failed run leaves no WAN rule it opened and the service
#  not enabled: the systemd unit is installed only after the preflight, and
#  on any failure after that the cleanup below stops + disables the canary,
#  deletes the WAN rules this run added and removes the unit again when this
#  run created it (the dashboard then offers Install canaries again).
###############################################################################
set -e
# --- pinned versions: the one place to change them ---------------------------
OPENCANARY_VERSION=0.9.10
SCAPY_VERSION=2.8.0
# -----------------------------------------------------------------------------
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
API_WWW=/var/www/html
UNIT=/etc/systemd/system/opencanary.service
# the renderer is a package file (/usr/local/sbin/opencanary-render-conf); this
# script sits four levels below sbin's parent in the package and in a checkout
# (pkg/usr/local/share/tuxwall/scripts/opencanary -> pkg/usr/local/sbin)
RENDER_SRC="$HERE/../../../../sbin/opencanary-render-conf"
export DEBIAN_FRONTEND=noninteractive

UNIT_EXISTED=0
[ -e "$UNIT" ] && UNIT_EXISTED=1
STARTED=0
OPENED=""
WANIF=""

# --- cleanup after a failed run (tools/canary_install_check.py runs this block) ---
cleanup_failed_run() {
    echo "== cleanup: undoing this run =="
    if [ "$STARTED" = 1 ]; then
        systemctl disable --now opencanary.service >/dev/null 2>&1 || true
        echo "   opencanary.service stopped and disabled"
    fi
    for P in $OPENED; do
        ufw delete allow in on "$WANIF" to 0.0.0.0/0 port "$P" proto tcp >/dev/null 2>&1 || true
        echo "   tcp/$P WAN rule removed"
    done
    if [ "$UNIT_EXISTED" = 0 ] && [ -e "$UNIT" ]; then
        rm -f "$UNIT"
        systemctl daemon-reload >/dev/null 2>&1 || true
        echo "   opencanary.service unit removed (it was not there before this run)"
    fi
    echo "   no WAN port left open by this run; the canary is not enabled"
}
on_exit() {
    rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ]; then
        cleanup_failed_run
        echo "FAILED (exit $rc)"
    fi
    exit "$rc"
}
# --- end cleanup ---
trap on_exit EXIT
trap 'exit 143' TERM INT HUP

echo "== 1/6 system user + directories =="
getent group opencanary >/dev/null || groupadd --system opencanary
getent passwd opencanary >/dev/null || useradd --system --gid opencanary \
    --home-dir /var/lib/opencanary --shell /usr/sbin/nologin opencanary
mkdir -p /etc/opencanaryd

echo "== 2/6 venv + opencanary $OPENCANARY_VERSION + scapy $SCAPY_VERSION (from PyPI) =="
if ! apt-get install -y --no-install-recommends -o DPkg::Lock::Timeout=120 python3-venv; then
    echo "ERROR: apt-get could not install python3-venv (package lists out of date, or apt busy)." >&2
    exit 1
fi
if [ ! -x /opt/opencanary/bin/twistd ]; then
    python3 -m venv /opt/opencanary
    if ! /opt/opencanary/bin/pip install --quiet --disable-pip-version-check \
            "opencanary==$OPENCANARY_VERSION" "scapy==$SCAPY_VERSION"; then
        echo "ERROR: pip could not install opencanary==$OPENCANARY_VERSION scapy==$SCAPY_VERSION from PyPI." >&2
        exit 1
    fi
else
    # an existing canary keeps its OpenCanary (Update honeypot libraries manages it)
    if ! /opt/opencanary/bin/pip install --quiet --disable-pip-version-check "scapy==$SCAPY_VERSION"; then
        echo "ERROR: pip could not install scapy==$SCAPY_VERSION from PyPI." >&2
        exit 1
    fi
fi

echo "== 3/6 config template + renderer + webhook handler =="
install -o root -g root -m 0644 "$HERE/opencanary.conf.tmpl" /etc/opencanaryd/opencanary.conf.tmpl
# the renderer ships in the tuxwall package (3.6.0); from a checkout the package
# file is installed - one copy, so a router never keeps an old renderer
if [ ! "$RENDER_SRC" -ef /usr/local/sbin/opencanary-render-conf ]; then
    install -o root -g root -m 0755 "$RENDER_SRC" /usr/local/sbin/opencanary-render-conf
fi
SITE=$(/opt/opencanary/bin/python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
install -o root -g root -m 0644 "$HERE/tuxwall_canary_handler.py" "$SITE/tuxwall_canary_handler.py"
install -o root -g root -m 0644 "$HERE/opencanary.logrotate" /etc/logrotate.d/opencanary

echo "== preflight: public WAN IPv4 + free decoy ports =="
WANIF=$(python3 -c 'import json;print((json.load(open("/etc/tuxwall/interfaces.json")).get("wan") or {}).get("device") or "enp5s0")' 2>/dev/null || echo enp5s0)
# the renderer's own rule decides the address (first global IPv4 on the WAN)
if ! /usr/local/sbin/opencanary-render-conf >/dev/null; then
    echo "ERROR: no public (global) IPv4 on the WAN interface $WANIF." >&2
    echo "       The canary binds the WAN IPv4 only; behind CGNAT / double NAT (a private" >&2
    echo "       100.64.x / 10.x / 172.16-31.x / 192.168.x WAN address) it cannot run." >&2
    echo "       Nothing was started and no firewall rule was opened." >&2
    exit 1
fi
WANIP=$(python3 -c 'import json;print(json.load(open("/etc/opencanaryd/opencanary.conf"))["device.listen_addr"])')
PORTS=$(python3 -c '
import json
c = json.load(open("/etc/opencanaryd/opencanary.conf"))
print(" ".join(str(c[k[:-8] + ".port"]) for k in sorted(c)
               if k.endswith(".enabled") and c[k] is True and k[:-8] + ".port" in c and k != "snmp.enabled"))')
SSHPORT=$(python3 -c 'import json;c=json.load(open("/etc/opencanaryd/opencanary.conf"));print(c["ssh.port"] if c.get("ssh.enabled") is True else "")')
CONFLICT=""
SKIPSSH=""
for P in $PORTS; do
    # anything but the canary itself on 0.0.0.0 / [::] / * / the WAN IPv4 blocks its bind
    WHO=$(ss -Htlnp | awk -v ip="$WANIP" -v p="$P" '
        { n = split($4, a, ":"); if (a[n] != p) next
          addr = substr($4, 1, length($4) - length(p) - 1)
          if ((addr == "0.0.0.0" || addr == "[::]" || addr == "*" || addr == ip) && $0 !~ /twistd/) {
              match($0, /\(\("[^"]+"/); print (RSTART ? substr($0, RSTART + 3, RLENGTH - 4) : "a service") ; exit } }')
    [ -z "$WHO" ] && continue
    # the SSH server of the router itself on the port of the SSH decoy: leave that decoy out
    # instead of failing (sshd on a fresh install listens on 0.0.0.0:22), unless
    # it is the only decoy
    if [ "$P" = "$SSHPORT" ] && [ "$PORTS" != "$P" ]; then
        SKIPSSH="$WHO"
        continue
    fi
    CONFLICT="$CONFLICT
       port $P/tcp: $WHO listens on every address (or on $WANIP)"
done
if [ -n "$SKIPSSH" ] && [ -z "$CONFLICT" ]; then
    echo "   NOTE: port $SSHPORT/tcp is used by $SKIPSSH, so the SSH decoy is left out."
    echo "         To add it later: bind sshd to the LAN address(es) (ListenAddress in"
    echo "         /etc/ssh/sshd_config.d/), then run this install again."
    # the installed copy of the template only; step 3 installs the shipped one again on a re-run
    sed -i 's/"ssh\.enabled": *true/"ssh.enabled": false/' /etc/opencanaryd/opencanary.conf.tmpl
    if ! grep -q '"ssh\.enabled": false' /etc/opencanaryd/opencanary.conf.tmpl \
            || ! /usr/local/sbin/opencanary-render-conf >/dev/null; then
        echo "ERROR: could not switch the SSH decoy off in /etc/opencanaryd/opencanary.conf.tmpl." >&2
        exit 1
    fi
fi
if [ -n "$CONFLICT" ]; then
    echo "ERROR: the canary cannot bind its decoy ports on $WANIP:$CONFLICT" >&2
    echo "       Stop or move that program, then run the install again. Nothing was started." >&2
    exit 1
fi

echo "== 4/6 dashboard receiver (canary hits -> CrowdSec ban + community report) =="
# The canary webhook route (/api/canary/hit) ships with tuxwall v2.9.x.
systemctl is-active --quiet tuxwall.service || {
    echo "WARNING: tuxwall is not running - webhook events will 403 until it is."
}

echo "== 5/6 systemd unit + start the canary =="
install -o root -g root -m 0644 "$HERE/opencanary.service" "$UNIT"
# The log holds captured attack credentials - root/group readable only
[ -f /var/log/opencanary/opencanary.log ] && \
    chmod 0640 /var/log/opencanary/opencanary.log

systemctl daemon-reload
STARTED=1
systemctl enable --now opencanary.service
sleep 5
if ! systemctl is-active --quiet opencanary.service; then
    echo "ERROR: opencanary.service did not stay up ($(systemctl is-active opencanary.service || true))." >&2
    echo "       Last log lines:" >&2
    journalctl -u opencanary.service -n 15 --no-pager >&2 || true
    exit 1
fi
echo "active"

echo "== 6/6 firewall: open WAN IPv4 rules ONLY for ports the canary actually bound =="
# the address twistd was given (chosen by the renderer), not the first one on the WAN
WANIP=$(python3 -c 'import json;print(json.load(open("/etc/opencanaryd/opencanary.conf"))["device.listen_addr"])')
for P in $(ss -Htlnp | awk -v ip="$WANIP" '$4 ~ "^"ip":" && /twistd/ {split($4,a,":"); print a[length(a)]}' | sort -u); do
    case "$P" in
        22|5900|1433|6379)  # canary ports only - the tarpit owns its own rules
            if ! OUT=$(ufw allow in on "$WANIF" to 0.0.0.0/0 port "$P" proto tcp comment tuxwall-canary 2>&1); then
                echo "ERROR: ufw could not open tcp/$P on $WANIF: $OUT" >&2
                exit 1
            fi
            # a rule that was already there ("Skipping adding existing rule") is not ours to remove
            case "$OUT" in *Skipping*) ;; *) OPENED="$OPENED $P" ;; esac
            echo "   tcp/$P allowed on IPv4 (canary bound it)"
            ;;
    esac
done

echo "== egress containment: the canary user may only reach the webhook + local DNS =="
# Same definition as the installer/postinst (owner-match REJECT in
# ufw-before-output, before the lo-ACCEPT anchor). Idempotent; best-effort.
CE=""
for cand in "$HERE/../../../../../../../www/includes/canary_egress.py" "$API_WWW/includes/canary_egress.py"; do
    [ -f "$cand" ] && { CE="$cand"; break; }
done
if [ -n "$CE" ]; then
    PYTHONDONTWRITEBYTECODE=1 python3 "$CE" --apply || true
    if PYTHONDONTWRITEBYTECODE=1 python3 "$CE" --check >/dev/null 2>&1; then
        echo "   containment present (before.rules + before6.rules)"
    else
        echo "   WARNING: containment not confirmed - check /etc/ufw/before*.rules"
    fi
else
    echo "   WARNING: canary_egress.py not found - containment not checked"
fi

echo
echo "DONE. Canary emulators live on the WAN address only."
echo "Events: /var/log/opencanary/opencanary.log - every global source is"
echo "auto-banned via CrowdSec and reported to tuxwall.org."
