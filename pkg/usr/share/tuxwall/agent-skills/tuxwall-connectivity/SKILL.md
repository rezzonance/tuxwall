---
name: TuxWall connectivity
description: Use when the LAN or a network segment has no internet, DNS names fail, devices get no IP address (DHCP), IPv6 breaks, WireGuard clients cannot connect, or everything is slow - including the "no IPv4 after a reboot" NAT race. Collect, decide, smallest safe fix, verify.
---

# Connectivity triage on TuxWall

Detect, don't assume: take interface names, subnets and roles from the facts file or
`/etc/tuxwall/interfaces.json` (`wan.device`, `lan`, `opt[]`, `vpn[]`), then confirm live.
Diagnose read-only first, change one thing at a time, re-verify after every fix.
Restarting unbound, kea, systemd-networkd, wg-quick or suricata blips the whole LAN: ask first.
Never stop crowdsec/bouncer/suricata/unbound/ufw to "test".
First pass without commands: the read-only tools `tuxwall_interfaces` (roles, link, addresses), `tuxwall_dhcp_leases`,
`tuxwall_dns_stats`, `tuxwall_incidents`, `tuxwall_insights` (WAN throughput, DNS rates, load). Use the bundle below
for what they do not show.

## 0. Collect bundle (read-only, one command at a time)
```
ip -br addr; ip route show default; ip -6 route show default
sudo tuxwall-diag nat
sudo tuxwall-diag health
sudo tuxwall-diag boot
```
`sudo tuxwall-diag service <unit>` shows one service's status + journal (systemd-networkd, unbound,
kea-dhcp4-server, ...). sudo accepts only the exact lines in AGENTS.md ("Commands you may run with sudo");
for anything else, tell the owner the command - the owner runs it.
Severity order: no-internet > dns-dead > dhcp-fail > dashboard-down > slow > wireguard > ipv6.

## No internet for the LAN (router itself may be fine)
1. Router out? `ping -c3 1.1.1.1`. No: WAN problem - `sudo tuxwall-diag network` (networkctl, lease, routes); no address ->
   the owner runs `sudo networkctl renew <wan>`; still nothing -> ISP/cable/modem (MAC binding on a new router: ask before
   cloning a MAC).
2. Exactly one IPv4 default route via the WAN? Strays from an interface event: the owner runs `ip route del` after you
   explain which route.
3. Router pings out, LAN does not -> NAT. `sudo tuxwall-diag nat` must say "MASQUERADE on <wan>: present".
   - Known boot race (IPv4 outage on this product): tuxwall-nat ran before the WAN had a DHCP lease and set no NAT.
     Check `sudo tuxwall-diag service tuxwall-nat` and `systemctl cat tuxwall-nat` (drop-in `TUXWALL_WAN_IFACE` must
     equal the WAN role).
   - Fix (ask the owner, then): `sudo systemctl restart tuxwall-nat` (oneshot with RemainAfterExit - `start` is a no-op
     once "active"). Verify by effect: `sudo tuxwall-diag nat` says present, a LAN client browses.
   - LAN NAT is owned by tuxwall-nat (`/usr/local/sbin/tuxwall-nat-ensure`), not by ufw before.rules: never add NAT stanzas there (ufw reload duplicates them).
4. WAN IP just changed and some flows hang: the owner runs `sudo conntrack -D -s <old-wan-ip>`. Never `conntrack -F`
   without explicit consent.
5. Only one segment (IoT/OPT/VPN) affected: check its forward rule to the WAN in the zone policy (facts) and
   `sudo ufw status verbose` (look for the device).

## DNS dead (ping 1.1.1.1 works, names fail)
- `sudo tuxwall-diag unbound` (unbound-control status, every listen address answers, a recursive test query),
  `sudo tuxwall-diag service unbound`, `dig @127.0.0.1 <name>`, `sudo unbound-checkconf`.
- Crash loop while `unbound-checkconf` is clean = an `interface:` line binds an address that is down (a single-client NIC such as a
  work-PC port without link). Fix: bind only always-present interfaces (loopback, LAN, VLANs); reach the transient subnet with
  `access-control:` only. Ask before restarting unbound (`sudo systemctl restart unbound`).
- `validation failure` -> clock: `chronyc tracking` before touching DNS.
- 53 must never listen on the WAN address.
- One client/site only: `sudo cscli decisions list` (look for the IP), `grep -r <domain> /var/lib/unbound/`, client bans;
  whitelist on the Blocklists page.

## DHCP fail (no leases)
- `sudo tuxwall-diag kea`: the Kea socket on every LAN interface ("no socket on <iface>" = Kea runs but does not serve
  it - after a fast boot or a link that came up late; fix: ask, then `sudo systemctl restart kea-dhcp4-server`), the config
  (secrets hidden) and the log; `sudo kea-dhcp4 -t /etc/kea/kea-dhcp4.conf` checks the config; `sudo tuxwall-diag leases`.
- "failed to select subnet" = pool/subnet drift: each subnet4 `interface` must hold an address inside its `subnet`.
- "exhausted" = pool full. VLAN clients only: the tagged sub-interface must be UP and the switch port tagged.
- Prefer dashboard DHCP edits (they back up and hot-reload). A hand edit is the owner's: `cp -a` backup,
  `kea-dhcp4 -t`, then `sudo systemctl reload-or-restart kea-dhcp4-server`.
- A segment with "no link" in the facts (e.g. a dedicated work-PC port) simply has no clients right now - not a fault.

## IPv6
- `ip -6 route show default` (finite expiry), `sudo tuxwall-diag service radvd`.
- sync-ipv6-pd is an optional local helper (not part of TuxWall). Only if `systemctl status sync-ipv6-pd` finds the unit:
  prefix rotated -> the owner runs `sudo systemctl start sync-ipv6-pd`. Without it the LAN prefix
  comes from the netplan/networkd config (DHCPv6-PD in networkd, or a static prefix) - check `ip -6 addr` on the LAN.
- `sudo tuxwall-diag ipv6`: TuxWall-managed or "managed outside" (reasons) and the take-over wizard's preview. Moving a
  hand-made setup to TuxWall is the owner's job (Interfaces -> WAN card -> "Take over..."; "Undo take-over" later) -
  never edit those files yourself; suggest it to the owner instead.

## WireGuard
- `sudo tuxwall-diag wg`: handshake < 3 min = connected. No handshake: UDP 51820 allowed on the WAN? WAN IP changed (client endpoint stale)?
  Handshake but no traffic: AllowedIPs or MTU (1280 on the client). Never paste peer configs or keys into chat or web files.

## Slow / bufferbloat
- `tc qdisc show` (cake on the ifb device), `sudo tuxwall-diag service tuxwall-sqm`; qdisc lost -> ask, then
  `sudo tuxwall-sqm.sh` (re-applies the shaping; `sudo tuxwall-sqm.sh --dry-run` shows what it would do).
  Suricata is passive (af-packet) and not a cause of slowness.

## Done
On box: one default route per family, NAT rule present, services active, no new errors in the journal.
Client side: ask the owner to confirm a device on the affected segment browses again.
