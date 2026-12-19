#!/bin/bash
# TuxWall SQM - CAKE qdisc on the WAN port.
# Phase 1: egress (upload) shaping + per-LAN-host fairness
# Phase 2: ingress (download) shaping via IFB + per-LAN-host fairness
#
# Shipped in the package since 3.3.5 (before: tuxwall-install.sh only, so
# apt installs had no script and the dashboard said "SQM script missing").
# Every per-box value comes from config, never from this file:
#   /etc/tuxwall/sqm.conf        WAN=, UP_RATE=, DOWN_RATE= (Bandwidth > Traffic Shaping),
#                                LINK= / OVERHEAD= / MPU= (the line's framing, see below)
#   /etc/tuxwall/interfaces.json the WAN role, when sqm.conf names no WAN
#
# Usage: tuxwall-sqm.sh [--dry-run]
#   --dry-run  print the tc/ip/modprobe commands instead of running them
set -u

DRY_RUN=0
case "${1:-}" in
    "") ;;
    --dry-run|-n) DRY_RUN=1 ;;
    *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

run() {
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $*"
    else
        "$@"
    fi
}

# The WAN - for SQM, WAN= in sqm.conf comes FIRST (not wan.py's wan_iface -> role -> route):
#   1. WAN= in /etc/tuxwall/sqm.conf when not empty - a mirror of the role, written by the
#      installer and by Interfaces -> Apply (assign_plan r_sqm); the dashboard writes it back
#      unchanged; the incident check raises sqm:wan-mismatch when it differs from the WAN;
#   2. else the role in /etc/tuxwall/interfaces.json;
#   3. else the default route's device (wan.sh tw_wan_dev).
# 3.6.0: none of them -> SQM is not applied (was a fixed "eth0"); an empty WAN= no longer
# clears the role (was: an empty interface name).
WAN=""
IFB="ifb4wan"

# Set to ~95% of your provisioned upload speed to avoid ISP queue buildup
UP_RATE="95mbit"
# Set to ~92% of your provisioned download speed
DOWN_RATE="920mbit"

# The WAN role recorded in /etc/tuxwall/interfaces.json replaces the default.
_w=""
if [ -r /etc/tuxwall/interfaces.json ]; then
    _w="$(python3 -c 'import json; print((json.load(open("/etc/tuxwall/interfaces.json")).get("wan") or {}).get("device") or "")' 2>/dev/null)"
    [ -n "$_w" ] && WAN="$_w"
fi

# Dashboard-managed override: Bandwidth > Traffic Shaping writes /etc/tuxwall/sqm.conf
# (WAN=, UP_RATE=, DOWN_RATE=). Values there win over the defaults above.
SQM_CONF="/etc/tuxwall/sqm.conf"
if [ -r "$SQM_CONF" ]; then
    # shellcheck disable=SC1090
    . "$SQM_CONF"
fi
[ -n "$WAN" ] || WAN="$_w"
if [ -z "$WAN" ]; then
    TW_WAN_SH="${TUXWALL_LIB_DIR:-/usr/local/lib/tuxwall}/wan.sh"
    # shellcheck source=../lib/tuxwall/wan.sh
    [ -r "$TW_WAN_SH" ] && . "$TW_WAN_SH" && WAN="$(tw_wan_dev)"
fi
if [ -z "$WAN" ]; then
    echo "no WAN interface (no WAN role, no WAN= in $SQM_CONF, no default route) - SQM not applied"
    exit 1
fi

# The line's framing (3.7.0). CAKE must know the per-packet overhead of the link
# that is the real bottleneck, or it shapes a little too fast (bloat returns):
#   LINK=            unset/empty: "overhead 18 mpu 64" (DOCSIS cable - what every
#                    TuxWall used before 3.7.0; the command stays byte-identical)
#   LINK=<keyword>   one of CAKE's own link keywords below (tc-cake(8))
#   LINK=custom      OVERHEAD=<-64..256> MPU=<0..256> from sqm.conf
# Anything else falls back to the default with a warning (never a broken tc call).
OH_ARGS=(overhead 18 mpu 64)
case "${LINK:-}" in
    "") ;;
    docsis|ethernet|bridged-ptm|pppoe-ptm|pppoe-vcmux|pppoe-llcsnap|bridged-vcmux|bridged-llcsnap|\
    pppoa-vcmux|pppoa-llc|ipoa-vcmux|ipoa-llcsnap|conservative|raw)
        OH_ARGS=("$LINK") ;;
    custom)
        if [[ "${OVERHEAD:-}" =~ ^-?[0-9]{1,3}$ ]] && (( OVERHEAD >= -64 && OVERHEAD <= 256 )) &&
           [[ "${MPU:-0}" =~ ^[0-9]{1,3}$ ]] && (( ${MPU:-0} <= 256 )); then
            OH_ARGS=(overhead "$OVERHEAD" mpu "${MPU:-0}")
        else
            echo "warning: LINK=custom needs OVERHEAD=-64..256 and MPU=0..256 in $SQM_CONF - using overhead 18 mpu 64"
        fi ;;
    *)
        echo "warning: unknown LINK=${LINK} in $SQM_CONF - using overhead 18 mpu 64" ;;
esac

# A previous WAN (this boot) still has CAKE and an ingress redirect into $IFB, which is
# deleted and recreated below: once it is gone, everything arriving on that port is dropped -
# a PPPoE port carries the session (lab finding, 3.7.0), a swapped-out WAN port may now be a
# LAN. Free it first, before waiting for the new WAN (ppp0 appears only after the login).
SQM_STATE="${TUXWALL_SQM_STATE:-/run/tuxwall-sqm.wan}"
_old="$(cat "$SQM_STATE" 2>/dev/null || true)"
if [[ "$_old" =~ ^[A-Za-z0-9_.@-]{1,15}$ ]] && [ "$_old" != "$WAN" ]; then
    run tc qdisc del dev "$_old" root 2>/dev/null || true
    run tc qdisc del dev "$_old" ingress 2>/dev/null || true
    echo "SQM: the previous WAN $_old is no longer shaped"
    [ "$DRY_RUN" = 1 ] || rm -f "$SQM_STATE"
fi

# Wait up to 30s for the WAN port (reboot ordering)
n=0
while ! ip link show "$WAN" >/dev/null 2>&1; do
    if [ "$DRY_RUN" = 1 ]; then
        echo "# WAN $WAN not found (a real run waits 30 s, then aborts)"
        break
    fi
    n=$((n + 1))
    [ "$n" -ge 30 ] && echo "WAN $WAN not found, aborting" && exit 1
    sleep 1
done

# Clean slate (idempotent re-runs)
run tc qdisc del dev "$WAN" root 2>/dev/null || true
run tc qdisc del dev "$WAN" ingress 2>/dev/null || true
run ip link del "$IFB" 2>/dev/null || true

# --- Phase 1: upload ---
# dual-srchost = fair split between LAN hosts while contending
# ack-filter   = reclaim upload wasted on TCP ACK floods (asymmetric links)
# nat          = see through NAT so fairness applies per real host
# overhead/mpu = the line's framing (OH_ARGS above; DOCSIS by default)
run tc qdisc replace dev "$WAN" root cake \
    bandwidth "$UP_RATE" diffserv3 nat dual-srchost ack-filter \
    "${OH_ARGS[@]}"

# --- Phase 2: download ---
# Can't queue what already arrived, so redirect ingress to a virtual IFB
# and shape there. dual-dsthost = fair split toward LAN hosts.
run modprobe ifb 2>/dev/null || true
run ip link add name "$IFB" type ifb || { echo "failed to create $IFB"; exit 1; }
run ip link set "$IFB" up
run tc qdisc add dev "$WAN" handle ffff: ingress
run tc filter add dev "$WAN" parent ffff: matchall action mirred egress redirect dev "$IFB"
run tc qdisc replace dev "$IFB" root cake \
    bandwidth "$DOWN_RATE" diffserv3 nat dual-dsthost \
    "${OH_ARGS[@]}"

if [ "$DRY_RUN" = 1 ]; then
    echo "SQM dry run: up=$UP_RATE down=$DOWN_RATE on $WAN (+$IFB) - nothing changed"
else
    echo "$WAN" > "$SQM_STATE" 2>/dev/null || true
    echo "SQM active: up=$UP_RATE down=$DOWN_RATE on $WAN (+$IFB)"
fi
