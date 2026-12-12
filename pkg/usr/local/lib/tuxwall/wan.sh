# TuxWall: the WAN device from the IPv4 default route, for shell scripts.
#
# Sourced (". /usr/local/lib/tuxwall/wan.sh") by the package postinst, tuxwall-nat-ensure
# (boot, NAT), tuxwall-nginx-render and tune-suricata.py. POSIX sh + ip + awk only: no
# Python, no jq - tuxwall-nat-ensure runs at boot and must not execute code from the web
# root. www/includes/wan.py applies the same rule; tools/wan_sh_check.py compares both on
# the same route fixtures.
#
# The rule: the word after "dev" on the first `ip -4 route show default` line
#   default via 192.0.2.1 dev enp5s0 proto dhcp src 192.0.2.10 metric 100   -> enp5s0
#   default dev ppp0 scope link                                             -> ppp0
# and nothing when there is no default route. (Until 3.6.0 the scripts printed field 5,
# which is the device only when the route has a gateway: for PPPoE's "default dev ppp0
# scope link" it was the word "link".)
#
# Which source counts first (the wan_iface setting, the interfaces.json WAN role, the
# default route) stays with each caller for now; unifying it is step 3b.

# The device of the first IPv4 default route, or nothing.
tw_wan_dev() {
    ip -4 route show default 2>/dev/null | awk 'NR == 1 {
        for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }
        exit
    }'
}

# The device of every IPv4 default route line (multipath next-hops included), one per line.
tw_wan_devs() {
    ip -4 route show default 2>/dev/null | awk '{
        for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); break }
    }'
}
