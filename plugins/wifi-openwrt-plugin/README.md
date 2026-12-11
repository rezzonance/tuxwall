# OpenWrt Access Points plugin for TuxWall

WiFi dashboard for OpenWrt **dumb APs** — no controller required. Read-only
by default; management is opt-in. Companion to the UniFi plugin (same view
model, different hardware): install whichever matches your access points, or
both for mixed environments.

## What's new in 0.5.7

- **Help notes.** Each tab starts with a one-line note on what it shows, with
  key points and an "Ask AI" button (TuxWall 3.5.3+; older versions show none).

## What's new in 0.5.6

- **Password mode keeps the password off the command line.** `sshpass` now
  reads it from its environment (`sshpass -e`) instead of `-p <password>`,
  which every local user could briefly see in the process list.

## What's new in 0.5.5

- **State in the plugin's own home.** On TuxWall 3.5.3+ every plugin runs as
  its own system account (`twp-openwrt`) with a private home. The 24 h
  history, counters, learned host keys and the audit log now live in
  `/var/lib/tuxwall/plugin-home/openwrt/state` and survive TuxWall restarts
  and upgrades (the upgrade copies the old state over once); the mDNS name
  cache moved there too. Older TuxWall versions keep the previous locations.

## What's new in 0.5.4

- **TuxWall's own dialogs.** Every question the WiFi page asks (reboot,
  disconnect, apply to all access points, delete a network or VLAN, change a
  channel, trust a new host key, firmware check) uses the TuxWall dialog on
  TuxWall 3.5+ instead of the browser's pop-up (older versions keep the
  browser's).
- **Quieter browser console.** The SSH and WiFi password fields sit in forms
  with a hidden name for password managers, so Chrome no longer warns about
  them. Enter never submits anything. Nothing changes on screen.

## What's new in 0.5.3

- **Muting a device silences all its client alerts.** A device in *Don't
  warn about these devices* (or muted with the button in its details on
  the WiFi page) no longer raises any client alert: failed transmissions
  (also with dropped connections), flapping, weak signal or possibly
  sticky. It is left out of the weak-signal and sticky lists, gets no
  flapping alert, and an alert that is open for it resolves on the next
  check (the weak-signal alert resolves when no unmuted client is left).
  Its stats, grade and badges stay on the WiFi page, marked *muted*.

## What's new in 0.5.2

- **Alert types.** The plugin lists the alerts it raises (access point
  unreachable, SSH host key changed, radio down, flapping client, failed
  transmissions, weak signal, congested channel, overlapping channels,
  sticky clients, config drift, check failed) so TuxWall 3.4.3+ shows them
  under System → Alerts → Alert types, where each one can be *Push +
  dashboard*, *Dashboard only* or *Off*. The info-level ones (clients
  retrying many transmissions, possibly sticky clients) default to
  *Dashboard only*; everything else keeps pushing as before. No change on
  older TuxWall versions.

## What's new in 0.5.1

- **Failed-transmission alerts that make sense for 2.4 GHz IoT.** mt76
  counts every retried frame as *failed*, and ESP32 devices (Shelly,
  ESPHome, many Tuya plugs) retry a lot when Bluetooth and Wi-Fi share the
  radio or power saving is on — 20–35 % with a strong signal and no real
  loss. Now:
  - separate limits per band, in the plugin settings: **2.4 GHz 40 %**,
    **5/6 GHz 25 %** (5–95), still judged only on ≥ 500 packets per poll;
  - a client counts only when it is over its limit in **3 polls in a row**
    (~15 minutes);
  - sustained retries alone are an **info** alert: listed in System → Alerts
    and the WiFi page, but below the default push threshold (*warning*), so
    no notification. It becomes a **warning** (pushed) only when the same
    client also drops its connection — flapping (≥ 6 disconnects in the log
    window) or ≥ 3 disconnects in the last 30 minutes;
  - **don't warn about this device** — per-client mute (*Don't warn about
    these devices* setting, or the button in a client's details on the WiFi
    page); muted clients still show their link quality;
  - ESP32-looking clients (Espressif MAC prefix, ESPHome / Shelly mDNS
    announcement, or names such as `shelly…`, `esphome…`, `lwip0`) get a
    short fix hint in the alert (see *Troubleshooting*);
  - the client quality grade uses the band limit too (poor at the limit,
    fair from 40 % of it), so 2.4 GHz IoT devices are no longer all *poor*.

## What's new in 0.5.0

- **AP health** on every AP card: CPU (busy % between polls, plus load average
  and core count), memory used, temperature (thermal zones / hwmon), uptime,
  firmware (OpenWrt release + kernel) and free overlay storage.
- **Per-radio airtime**: channel, width, band, tx power, noise floor and
  **channel busy %** from `iw dev … survey dump` (busy / receive / transmit
  time deltas between polls), with an interference hint (congestion, high
  noise floor, airtime used by neighbouring networks).
- **Per-client link quality**: signal (and average), noise / SNR, tx / rx PHY
  rate, Wi-Fi standard (4/5/6/7 from capabilities or HT/VHT/HE/EHT rate info),
  MCS and spatial streams, connected and inactive time, tx retries and
  **failed transmissions %** (deltas), and a **good / fair / poor** grade with
  the reasons. Select a client row for the full detail panel.
- **24-hour history** (5-minute samples): clients per AP and per band,
  throughput per AP (to / from clients) and channel busy % per radio, drawn as
  inline SVG charts.
- **Highlights** — conservative problem checks, raised as TuxWall incidents
  only when sustained: congested channels (busy ≥ 70 % averaged over the last
  three samples), your own APs on overlapping channels (computed from the real
  centre frequency and width), clients with many failed transmissions (over
  the band limit — 0.5.1: 40 % on 2.4 GHz, 25 % on 5/6 GHz — over ≥ 500
  packets in three polls in a row) and *possibly sticky* clients (very
  weak on their current AP while another of your APs had them ≥ 10 dB better
  within the last 30 minutes — OpenWrt cannot measure a client from an AP it is
  not associated with, so this is a hint, not a measurement).
- **Per-AP actions** (only with *AP management* enabled; each asks for
  confirmation and is audited): reboot AP, disconnect a client (optional ban
  time), restart a radio, locate (blink an LED for 30 s, then restore it) and a
  **firmware update check** against downloads.openwrt.org (read-only — never
  runs sysupgrade).
- **SSH host-key pinning**: each AP's host key is pinned on the first
  successful connection; a changed key is refused with a clear message and a
  confirmed **Re-trust host key** action.

## What it does

- **Overview** — per-AP cards (model, firmware, kernel, uptime, health meters,
  throughput, radios with channel / width / tx-power / noise / busy %, SSIDs
  with client counts), highlights, 24-hour history charts, signal and
  distribution charts, and a client table with IP, SSID, AP, signal / SNR,
  link (rate, standard, MCS × streams), quality grade and connection time.
  Includes **config parity** (wireless settings compared across APs — drift
  raises an incident) and **flapping-client detection** from the hostapd log.
- **Networks & VLANs** *(opt-in management)* — create, edit, rename, disable or
  delete SSIDs across **all APs in one pass**: security (WPA2 / WPA3 / mixed /
  open), passwords, and network binding (lan / iot / …). VLAN management
  creates the full dumb-AP recipe (switch VLAN + bridge + DHCP-client
  interface + DHCP/RA guards) on every AP at once, edits tagged/untagged
  ports, and deletes safely — refusing while any SSID is still bound to the
  VLAN's interface, and never touching VLAN 1 (management). Changes apply
  via `uci commit` + a detached network reload, so SSH sessions confirm
  before the stack restarts. Requires the "AP management" setting.
- **RF Environment** — on-demand channel scan from the APs: neighbour
  networks with signal and width, per-channel interference load, and a
  recommended channel per radio (DFS-aware, excludes channels your own APs
  occupy). One click applies the recommendation to that AP. Scanning blips
  clients briefly, so it never runs automatically.
- **Events** — connect / disconnect timeline parsed from hostapd logs
  (`logread`), including the auth algorithm used, plus the **management
  actions** audit list.
- **Incidents** — unreachable APs, changed SSH host keys (critical), radios
  that are down, weak-signal clients (≤ -75 dBm), config drift between APs,
  flapping clients, congested channels, overlapping channels of your own APs,
  clients with many failed transmissions (*info*, not pushed; *warning* when
  the client also drops its connection) and possibly sticky clients.
- **Inventory** — hardware / firmware / target / kernel table across all APs,
  with the firmware update check.

## Actions (AP management)

Enable **AP management** in the plugin settings first. Every action asks for
confirmation in the dashboard and is written to three places: the plugin's
audit list (Events tab), the router journal (`journalctl -t tuxwall-openwrt`)
and the AP's own log (`logread -e tuxwall`). The TuxWall plugin interface does
not tell the plugin *which* admin clicked, so audit lines record what and
where, not who (the dashboard's access log has the session).

| Action | What runs on the AP |
| --- | --- |
| Reboot AP | `reboot` (detached, after the SSH session has confirmed) |
| Disconnect client | `ubus call hostapd.<iface> del_client` on the interface the client is associated with (deauth, reason 5, ban time 0 s by default, up to 1 h); falls back to `iw dev <iface> station del`; refused if the client is not associated |
| Restart radio | `wifi down <radio>; wifi up <radio>` (detached) — only for a `wifi-device` that exists in `/etc/config/wireless` |
| Locate | sets the chosen LED (status LED preferred) to the `timer` trigger for 30 s, then restores its previous trigger / brightness (netdev settings included); refused while that LED is already blinking |
| Firmware check | nothing — the **router** fetches `downloads.openwrt.org/.versions.json` (and the target's `profiles.json` to confirm an image exists for the board; generic targets such as x86 show *image not verified*), cached 12 h |
| Re-trust host key | nothing — `ssh-keyscan` of the AP; the new key is pinned only after you confirm its fingerprint |

All values that reach a remote shell (client MAC, radio name, LED name,
durations) are validated against strict patterns and shell-quoted; anything
else is rejected before an SSH connection is made.

The existing SSID / VLAN / channel management is unchanged and is now audited
too (never including passphrases).

## How it talks to the APs

One SSH round-trip per AP (parallel), running a read-only POSIX shell script
via stdin:

```
ubus call system board / system info / network.wireless status
iwinfo <iface> info + assoclist for every wireless interface
ubus call hostapd.<iface> get_clients (when available)
iw dev; iw dev <iface> station dump; iw dev <iface> survey dump (in-use channel)
/sys/class/net/<iface>/statistics/{rx,tx}_bytes, /proc/stat, /proc/cpuinfo
/sys/class/thermal/*/temp, /sys/class/hwmon/*/temp1_input, /sys/class/leds/*/trigger
ip neigh show        → MAC → IP mapping for associated clients
logread | grep AP-STA-…  → event timeline
```

## Where history and state are kept

TuxWall runs plugin code unprivileged with a read-only, content-pinned plugin
directory (any file written there would break the integrity pin), so the
plugin keeps its state in the TuxWall service's **private temporary area**:
`/var/tmp/tuxwall-openwrt/` as seen by the plugin (on the host:
`/var/tmp/systemd-private-*-tuxwall.service-*/tmp/tuxwall-openwrt/`), a
`0700` directory with `0600` files:

- `state.json` — 24-hour ring buffer (≤ 320 samples, one per ≥ 4 minutes,
  ≤ 16 APs / 48 radios per sample), last counters for the deltas, recent
  per-client signal per AP (sticky hints, 30 minutes), per-client runs of
  polls over the failed-transmission limit (≤ 2000 clients, forgotten 30
  minutes after a client leaves), the audit list (last 200 actions) and the
  firmware-check cache;
- `known_hosts` — host keys learned on first connect.

Samples are taken whenever the plugin collects — mainly TuxWall's 5-minute
incident check, so history builds up even when nobody has the page open.
systemd clears this area when the TuxWall service restarts (package upgrade,
reboot), so **history and the audit list start empty after a TuxWall
restart**; the router journal keeps the audit lines. Host-key pins are
additionally saved in the plugin settings (`host_keys`, root-only `0600`
config file) by the dashboard, so they survive restarts — see below.

## Security

### SSH host-key pinning

- First successful connection to an AP: its host key is accepted and pinned
  (trust on first use) in the plugin's `known_hosts`. The next time an admin
  opens the WiFi page, the dashboard copies new pins into the plugin settings
  (`host_keys`), which is the authoritative, restart-proof copy.
- Every later connection uses `StrictHostKeyChecking=yes` against the pin. A
  different key is **refused**: the AP card shows *SSH host key changed —
  refused*, collection and management for that AP stop, and a **critical**
  incident is raised.
- **Re-trust host key** (on the AP card) reads the AP's current key, shows its
  SHA256 fingerprint next to the old one and pins it only after you confirm —
  and only if the key did not change again in between. Verify the fingerprint
  on the AP's console first:
  `dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key`.
- You can view or clear pins in **System → Plugins → OpenWrt Access Points →
  Settings → Pinned AP SSH host keys** (clearing a pin means the next connect
  trusts whatever key the AP presents).

### Running as a non-root user on the AP

`root` is the default because OpenWrt's management tools assume it. A
dedicated user works for **monitoring**, with these limits:

1. Create the user on each AP (e.g. `tuxwall`, shell `/bin/ash`, a home
   directory with `.ssh/authorized_keys` — dropbear honours per-user keys).
2. Grant read-only ubus access with an ACL file, e.g.
   `/usr/share/acl.d/tuxwall.json`:
   ```json
   { "user": "tuxwall",
     "access": {
       "system": { "methods": ["board", "info"] },
       "network.wireless": { "methods": ["status"] },
       "hostapd.*": { "methods": ["get_clients"] },
       "log": { "methods": ["read"] } } }
   ```
   then `service ubus restart` (or reboot).
3. `iw` / `iwinfo` station and survey dumps, `/proc`, `/sys` thermal / LED
   state and `ip neigh` are readable without root.

Lab-verified on OpenWrt 25.12.5 with the ACL above: the overview (health,
radios, clients and link quality, LEDs), events, config parity and the SSID /
VLAN lists work. The last three read `/etc/config/wireless`, which is
world-readable (`0644`) on a stock install — so a non-root account can also
read the Wi-Fi passphrases; it is not a secret boundary.

Needs root: **all management actions** (uci commit, `wifi`, reboot, LED
writes, `del_client`) — with another user they are refused with *management
actions need the root user on the access point* — and **RF scans** (need
`CAP_NET_ADMIN`; they report *scan failed*).

## Tests

`python3 plugins/wifi-openwrt-plugin/tests/test_openwrt.py` — stdlib-only
unit tests for the parsers (iw dev / station dump / survey dump, ubus
board / info, thermal, /proc/stat, LEDs), airtime and tx-failure deltas,
quality grading (with per-band limits), failed-transmission streaks, alert
severity / escalation / ESP32 hint, the per-device mute (failed
transmissions, flapping, weak signal, sticky clients) and settings validation, the
history ring buffer bounds, problem rules, firmware
version comparison, action script building (validation, shell syntax and a
stub run proving no injection), host-key pinning (TOFU, strict checking,
changed-key refusal, re-trust) and an end-to-end overview / incidents /
history run on sanitised OpenWrt 25.12 fixtures. No network access.

## Screenshots

Taken with sanitised stub data (documentation MACs / addresses):

- `overview-dark.png`, `overview-light.png` — AP cards with health, airtime,
  throughput, highlights, 24-hour history, charts and the client table
- `client-detail-dark.png` — link-quality detail panel with *Disconnect*
- `history-busy-dark.png`, `history-throughput-light.png` — history views
- `hostkey-changed-dark.png` — refused AP with *Re-trust host key*
- `inventory-dark.png` — firmware update check
- `events-audit-light.png` — management actions audit list
- `mobile-dark-1-aps.png`, `mobile-dark-2-highlights-history.png`,
  `mobile-light-3-client-detail.png` — phone layout

Client hostnames are resolved locally through unbound and mDNS on the firewall.
Read-only collection never writes to the APs. Management (opt-in via the
"AP management" setting) changes wireless / network config through
`uci commit` + `wifi reload` (or a detached network restart for VLANs), and
runs the per-AP actions listed above — nothing else.

## Setup

1. Create a dedicated key pair on the firewall:
   `ssh-keygen -t ed25519 -f ~/tuxwall-openwrt-key -N "" -C tuxwall-openwrt`
2. Add the public half to each AP:
   `echo "<contents of ~/tuxwall-openwrt-key.pub>" >> /etc/dropbear/authorized_keys`
3. Install the plugin, open **System → Plugins → OpenWrt Access Points**,
   paste the AP IPs and the private key, save, then **Test connection**.

Password auth is supported if `sshpass` is installed on the firewall, but
key auth is recommended.

## Settings

Besides the connection settings (access points, SSH user / port /
authentication, connect timeout, AP management, pinned host keys):

| Setting | Default | |
|---|---|---|
| Failed-transmission limit, 2.4 GHz (%) | `40` | 5–95 |
| Failed-transmission limit, 5/6 GHz (%) | `25` | 5–95 |
| Minimum packets per poll | `500` | 100–100000; quieter polls are not judged |
| Don't warn about these devices | empty | MAC addresses, comma / space separated; no failed-transmission, flapping, weak-signal or sticky alerts for them |

Invalid values fall back to the default and are listed under *Highlights*
on the WiFi page. A client is reported when it is over its band's limit in
3 polls in a row (~15 minutes; dashboard refreshes in between do not count
as extra polls).

## Troubleshooting

**Many failed transmissions on 2.4 GHz IoT devices.** With mt76 radios
(e.g. MediaTek-based APs) *tx failed* is roughly *tx retries*: retried
frames are counted as failed, so a high value does not mean lost data.
ESP32 devices retry a lot when Bluetooth and Wi-Fi share the radio or power
saving is on — turn off Bluetooth (Shelly: Settings → Bluetooth) or set
ESPHome `power_save_mode: none` (`wifi:` section; together with Bluetooth
this needs ESPHome 2025.8 or newer — older releases refuse it). ESPHome
Bluetooth proxies need Bluetooth, so expect ~20–30 % there; raise the
2.4 GHz limit or mute those devices. The alert is only pushed when such a client also
keeps dropping its connection.

## Client hostnames

Names are resolved best-first from:

1. **Kea DHCP leases** — authoritative, covers every DHCP client (phones,
   TVs, laptops). The lease file is root-only, so enable the optional
   one-time mirror (below) to activate this source.
2. **mDNS** (avahi-browse on the firewall) — works with zero setup; covers
   IoT that announces itself (Shelly, ESPHome, HomeKit, printers). Cached
   for ~60 s so refreshes stay fast.
3. **Reverse DNS** via unbound — usually empty on stock setups.

### Optional: mirror the Kea lease file (2 minutes, root)

```ini
# /etc/systemd/system/tuxwall-kea-mirror.service
[Unit]
Description=Mirror Kea lease file for the TuxWall OpenWrt plugin
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'cp /var/lib/kea/kea-leases4.csv /var/lib/tuxwall/kea-leases.csv && chmod 644 /var/lib/tuxwall/kea-leases.csv'
```

```ini
# /etc/systemd/system/tuxwall-kea-mirror.timer
[Unit]
Description=Refresh Kea lease mirror every 2 minutes
[Timer]
OnBootSec=1min
OnUnitActiveSec=2min
[Install]
WantedBy=timers.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tuxwall-kea-mirror.timer
```

The mirror contains hostnames, MACs and IPs (no credentials) and is what
the plugin reads at `/var/lib/tuxwall/kea-leases.csv`.

## Hardening options

- The plugin worker runs unprivileged (its own account `twp-openwrt` on TuxWall
  3.5.3+, `nobody` before) with a
  20-second timeout and a private /tmp; the private key is written to a
  0600 file inside a 0700 temp directory only for the duration of each
  collection, and SSH runs with `BatchMode`, `IdentitiesOnly`, no user or
  global ssh config and the pinned host key only.
- For stricter AP-side control, deploy a read-only status script on each AP
  and restrict the authorized key with `command="/bin/sh /root/status.sh"`,
  then have the plugin use that (the collector sends its script via stdin,
  so a forced-command wrapper is a drop-in change).
