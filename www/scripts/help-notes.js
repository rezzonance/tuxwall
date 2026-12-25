/* TuxWall — help notes: one compact "what is this page for" note at the top of every view and subtab.

   window.twHelpNote({ id, summary, points, askText, askContext, helpAnchor }) -> element
     id          stable key; the open / closed choice is kept per id in localStorage ("tw.help.<id>")
     summary     one sentence, shown on the collapsed line
     points      2-5 short key points, shown when expanded
     askText     the question "Ask AI" fills in (admins only: twAskButton returns null otherwise)
     askContext  optional string or function (read at click time); default: the page's live state
                 (stat cards, chosen ranges / filters, table row counts - never input values)
     helpAnchor  optional anchor on tuxwall.org/help.html for "Read more"
     onAsk       optional callback before the assistant opens (e.g. close a dialog)
   Text is plain: **bold** and `code` are the only markup (rendered as elements, never as HTML).

   Pages: <div class="tw-help-slot" data-help="view[/pane]"></div> at the top of each view or pane
   (index.html, and panes built by interfaces.js); the content comes from HELP below, which
   tools/help_notes_check.py reads between the help-notes markers (keep it plain JSON).
   Plugins: window.twHelpNote or api.helpNote, feature-detected (older cores have neither). */
(function () {
  "use strict";

  const HELP = /*help-notes*/{
    "overview": {
      "s": "Live health, traffic and security of the router on one page; each tile leads to the page with the details.",
      "p": [
        "**System Health** sums up services, resources and security checks; whatever lowers the score is listed under it.",
        "Tiles with **Review** (updates, exposed ports, active bans, last backup) open the page where you can act. Nothing on this page changes a setting.",
        "**Live Performance** shows CPU, memory, bandwidth, WAN latency and jitter; **Router Insights** points out trends early.",
        "**Attacks on Your Internet Connection** sums up blocked attempts from the internet: where they come from and the most persistent sources. **Open the attack map** goes to Security › Attacks for the live map."
      ],
      "ask": "Give me a quick health check of my router from the Overview page: what needs my attention first, and why?",
      "a": "t-overview",
      "ctx": ["#ov-health-score", "#ov-health-hint"]
    },
    "clients/dynamic": {
      "s": "Every device on your networks: DHCP leases plus devices the router has seen, with health, activity and access.",
      "p": [
        "**Networks** shows how full each DHCP address pool is (green, amber from 75 %, red from 90 %); click a network to list only its devices. Sorted by IP address, the list is grouped by network.",
        "Click a device for its panel: findings, activity, rename, **Mark as expected** and **Quarantine**.",
        "**Quarantine** follows the device by its MAC address and every address it uses, survives reboots and can end on its own. **Block internet** keeps the LAN and the router; **Isolate** leaves it only DNS, DHCP and ping to the router.",
        "**Ban** (Access column) blocks the device's current IP address with a ufw deny rule plus a DNS block. It doesn't follow a new lease: re-ban if the address changes. Quarantine and ban are separate; lift each where it was set.",
        "Health comes from device monitoring (Security › Local); **Flagged only** shows just the devices that need a look."
      ],
      "ask": "Look at my clients and their health: are there devices I should investigate, quarantine or rename?",
      "a": "t-devices"
    },
    "clients/static": {
      "s": "Fixed IP addresses for chosen devices, kept as reservations in Kea's config (kea-dhcp4.conf).",
      "p": [
        "A reservation ties one MAC address to one IP address; the device gets it at its next lease renewal or reconnect.",
        "Saving reloads Kea automatically. To move a device to another IP, delete the reservation and add it again.",
        "Port forwards and DMZ clients need a reservation, so they always reach the same device."
      ],
      "ask": "Review my static DHCP reservations: any duplicates, clashes with the pools, or devices that are never online?",
      "a": "t-dhcp"
    },
    "clients/pools": {
      "s": "The address ranges Kea hands out on each network, with the gateway and DNS servers clients are told to use.",
      "p": [
        "Each pool belongs to the interface whose address lies in its subnet; Kea only serves a subnet where that interface actually holds an address.",
        "On a setup managed by **Interfaces**, this table is read-only: a network's range, DNS servers, lease time and domain name are changed on **Interfaces → Networks**. On the old setup they are edited here; saving reloads Kea and keeps a backup of the previous config.",
        "No pool is needed for WireGuard (peer addresses are fixed in their configs) or the WAN (your ISP assigns it)."
      ],
      "ask": "Check my DHCP pools: are the ranges sensible for each network, and is any pool close to full?",
      "a": "t-dhcp"
    },
    "dns/stats": {
      "s": "How Unbound, the router's DNS resolver, is doing: query volume, cache hits and answers.",
      "p": [
        "A high **cache hit rate** means most lookups are answered from memory at once; **Avg Recursion** is how long the misses take.",
        "Response codes: **NOERROR** is a normal answer, **NXDOMAIN** includes names your blocklists block, a rising **SERVFAIL** points at upstream or DNSSEC trouble.",
        "**Unwanted Queries** are ones Unbound refused, for example from addresses it doesn't serve."
      ],
      "ask": "Explain my DNS statistics: is the cache working well, and do the response codes show a problem?",
      "a": "t-dns"
    },
    "dns/upstream": {
      "s": "Where Unbound sends lookups that miss the cache: to the root servers itself, or to a provider you pick.",
      "p": [
        "**Recursive** (default) resolves from the root servers, so no third party sees all your queries. Forwarding sends everything to the chosen provider; Quad9 and OpenDNS add their own filtering on top of your blocklists.",
        "**Encrypt upstream** (DNS-over-TLS, port 853) works with providers carrying the TLS tag; the tag alone doesn't switch it on. It covers only the router→provider hop: LAN devices still ask the router over plain port 53.",
        "Saving backs up `router-dns.conf` first, keeps listen addresses and ports, and hot-reloads Unbound; if `unbound-checkconf` rejects the result, the backup comes back.",
        "Mullvad's public DNS went offline on 2 November 2026, so it can no longer be picked; a router still using it should switch."
      ],
      "ask": "Compare my upstream DNS choice with the alternatives on this page (privacy, filtering, encryption). Should I change it?",
      "a": "t-dns",
      "ctx": ["#dns-up-current"]
    },
    "dns/ddns": {
      "s": "Keeps a hostname (Cloudflare, DuckDNS or a custom URL) pointing at this router's public address.",
      "p": [
        "Checked every 5 minutes and when an interface comes up. The provider is only contacted when the address changed, once a day to confirm, and with a growing pause after errors (an alert after three failed runs in a row).",
        "**IPv4** is the WAN address, or Cloudflare's address check (1.1.1.1) when the router sits behind another router or CGNAT. **IPv6** is the WAN's global address, else the router's global LAN address; temporary addresses are skipped.",
        "Tokens and passwords are kept root-only in `/etc/tuxwall/ddns.json` and never shown again; leave a field blank to keep it."
      ],
      "ask": "Check my Dynamic DNS entries: are they up to date, and is anything failing?",
      "a": "t-dns"
    },
    "domains": {
      "s": "Your own local names (for example nas.lan) that the router's DNS answers for every device on the LAN.",
      "p": [
        "Records go into their own Unbound include file; your manual DNS config is left alone.",
        "Ports can't travel through DNS: they are kept as a note and used for the quick-open link, so several services can share one IP.",
        "Records already defined elsewhere (e.g. `router-dns.conf`) carry a badge: import them here or delete them."
      ],
      "ask": "Review my local DNS records: duplicates, names pointing at addresses that no longer exist, or names that could clash?",
      "a": "t-domains"
    },
    "blocklists/activity": {
      "s": "What your blocklists actually block: blocked vs answered queries over time, the top blocked domains and the devices behind them.",
      "p": [
        "**Red** is blocked, **green** is answered normally. The range buttons (1 h / 24 h / 7 d) set every chart and the two query tiles on this page.",
        "Click a bar to list only what was blocked in that time window.",
        "**Allow** opens the Whitelist with the domain filled in; nothing changes until you press **Add to whitelist**.",
        "A high block rate usually means one device keeps retrying a blocked tracker: **Devices Blocked Most** shows which one."
      ],
      "ask": "Look at my blocklist activity: is my block rate normal, which device causes most blocks, and is anything blocked that I probably need?",
      "a": "t-blocklists"
    },
    "blocklists/sources": {
      "s": "Ad, tracker and malware lists merged into Unbound, so blocked domains resolve to nothing.",
      "p": [
        "Enabled sources are fetched and merged as **always_nxdomain** zones. Changes take effect on the next update: **Update Now** or the daily automatic one.",
        "**Browse lists** shows curated lists from tuxwall.org; lists already on this router are ticked.",
        "**Update History** shows each update: when, how many domains the list gained or lost, and which source failed; the raw log is under it.",
        "Whitelisted domains (and their subdomains) are never blocked by these lists."
      ],
      "ask": "Review my blocklist sources: are they all working, and is my combination of lists sensible?",
      "a": "t-blocklists"
    },
    "blocklists/rpz": {
      "s": "Response Policy Zones: rules per domain or per answer IP, plus feeds Unbound downloads and refreshes on its own.",
      "p": [
        "A policy can block (NXDOMAIN), drop (no answer), redirect, or exempt (passthru) a domain, or match the IP address in an answer.",
        "Policies apply at once through a hot Unbound reload: no restart, no downtime. Feeds need no cron job.",
        "**RPZ Activity** lists the hits of the last 24 hours with the client that asked."
      ],
      "ask": "Explain my RPZ policies, feeds and recent hits: are they doing what I expect?",
      "a": "t-blocklists"
    },
    "blocklists/whitelist": {
      "s": "Domains your blocklist sources must never block.",
      "p": [
        "A whitelisted domain also covers its subdomains.",
        "Changes take effect on the next update (**Update Now** on the Sources tab, or the daily one).",
        "Keep entries narrow: whitelisting a whole shared domain can let ads and trackers back in."
      ],
      "ask": "Something is blocked that shouldn't be: help me find which list blocks it and whether whitelisting it is safe.",
      "a": "t-blocklists"
    },
    "firewall/rules": {
      "s": "The ufw filter rules, checked from top to bottom: the first rule that matches decides.",
      "p": [
        "Managed rules (honeypot, canary, policy, WireGuard, NAT) carry a lock and can't be deleted or moved here; the chips filter Managed, Policy and Yours.",
        "Every change goes through the firewall guard: one that would lock you out, open dashboard or SSH ports to the internet, or remove the deception or containment rules is refused. A snapshot is taken first.",
        "Editing or disabling a rule shows a preview, and you confirm within **60 s**; otherwise the previous rules come back on their own.",
        "**Save snapshot** and **Restore** use the snapshot history on the Settings tab."
      ],
      "ask": "Review my firewall rules: is anything too open, redundant or in the wrong order?",
      "a": "t-firewall"
    },
    "firewall/findings": {
      "s": "What your ruleset actually does that you may not intend, with suggested fixes.",
      "p": [
        "Findings are sorted by severity; the #numbers jump to the rules involved.",
        "Every finding has a way forward: **Preview fix** when the dashboard can make the change, **Suggested fix** with the steps when it cannot, and **No fix needed** when it is only for your information.",
        "Suggestions are built from listening services, blocked traffic and templates. Nothing applies automatically: preview first.",
        "Applying takes a snapshot, then you confirm within **60 s**; without that the previous rules come back on their own."
      ],
      "ask": "Go through my firewall findings and suggestions: which are real risks, and which fixes do you recommend?",
      "a": "t-firewall"
    },
    "firewall/traffic": {
      "s": "What the firewall blocked recently: blocked attempts over time by port, the top blocked ports and sources, and a live log.",
      "p": [
        "Blocked traffic from the internet is mostly background scanning; a source that keeps coming back can be banned on Security › Attacks.",
        "The chart covers what the firewall log still holds. Click a port in **Top Blocked Ports** to show only that port; click it again for all.",
        "**Live View** follows the firewall log while Auto-refresh is on.",
        "To find out why one address or domain is blocked, use Security › Traffic › Diagnose."
      ],
      "ask": "Explain the firewall traffic on this page: is the blocked traffic normal internet noise or something targeted?",
      "a": "t-firewall"
    },
    "firewall/nat": {
      "s": "Port forwards that open a service on a LAN device to the internet, and soft-DMZ isolation for exposed devices.",
      "p": [
        "A port forward is a WAN→LAN DNAT rule (iptables) that survives reboots. Every forward is a service on the internet: keep the list short.",
        "Give the target a static DHCP reservation, so the forward always reaches the same device.",
        "**Soft DMZ**: the client stays on the LAN subnet, but forward drop rules stop it from opening connections to other LAN devices; it still reaches the router (DNS, management) and the internet."
      ],
      "ask": "Review my port forwards and DMZ clients: what is exposed to the internet, and is any of it risky?",
      "a": "t-firewall"
    },
    "firewall/settings": {
      "s": "Firewall on or off, the default policies, logging and the snapshot history.",
      "p": [
        "Keep **Default Incoming** on Deny: anything no rule allows is dropped. Turning the firewall off stops all packet filtering and asks first.",
        "**Snapshots** are restore points of the ufw config; managed rules always come from the current state.",
        "Restore shows a preview and the guard check, then you confirm within **60 s**; otherwise the previous firewall comes back on its own."
      ],
      "ask": "Check my firewall settings (default policies, logging) and snapshot history: is everything set safely?",
      "a": "t-firewall"
    },
    "interfaces/networks": {
      "s": "Every network the router serves, the port it uses, and what it hands out. Edit a network right on its card.",
      "p": [
        "Each card shows the port (link, speed), the router's address, DHCP, IPv6, access and WiFi for one network; **Edit** opens its settings in place.",
        "**Add network** puts a new network on a free port or as a VLAN on a shared port; **Ports not in use** lists the free ones.",
        "**Add backup internet line** puts a second internet line (LTE router, second modem) on a free port: when the main line fails for **15 s**, new connections move to it, and back after **2 min** of a healthy main line. **Test failover** tries it for 5 minutes.",
        "Edits collect in the bar at the bottom: **Review changes** shows every file first, nothing changes until Apply, and a change that could cut your session rolls back after **60 s** unless confirmed."
      ],
      "ask": "Explain my networks: which port does what, is anything missing a link or an address, is each one isolated the way it should be, and is my backup internet line ready to take over?",
      "a": "t-interfaces"
    },
    "interfaces/connection": {
      "s": "How the router reaches the internet: pick your line type, the port and any login, step by step.",
      "p": [
        "Choose the line type (cable, fibre, DSL and so on), the port the modem or ONT is plugged into, and the login or fixed address if your ISP gave you one.",
        "**Test line** checks for a PPPoE server without logging in; **Use these settings** adds them to your unsaved changes.",
        "A connection change you do not confirm within **60 s** after Apply is undone by itself."
      ],
      "ask": "Help me pick the right connection type for my internet line and check my WAN settings.",
      "a": "t-interfaces"
    },
    "interfaces/policy": {
      "s": "Who may reach whom: the effective access rules between your networks, read from today's firewall rules.",
      "p": [
        "Rows are where traffic starts, columns where it goes; select a cell to see the rules behind it.",
        "Admins press **Edit rules** to change a cell or give a network a preset; the change joins your other unsaved changes and is applied with them.",
        "The notes under the matrix point out exceptions, such as narrower rules that are checked first."
      ],
      "ask": "Explain my network policy matrix: which networks can reach each other, and is anything more open than it should be?",
      "a": "t-vlans"
    },
    "interfaces/diagnostics": {
      "s": "What the router really provides on each network: DHCP, IPv6 router advertisements, DNS, firewall, NAT and sensors.",
      "p": [
        "Each card lists the services bound to one network and whether they really serve it; **not listening** means the config names the network but the service doesn't answer there yet.",
        "WAN shows NAT, shaping (SQM) and the honeypot / canary; inner networks show DHCP, DNS and mDNS.",
        "To change what a network offers, edit it on the **Networks** tab."
      ],
      "ask": "Check the services bound to each of my networks: is anything missing or not listening where it should?",
      "a": "t-interfaces"
    },
    "security/attacks": {
      "s": "Blocked connection attempts from the internet: where they come from, who sends the most, and when.",
      "p": [
        "The map draws blocked inbound connections toward your router's location (set it in Settings › Map); click a pulsing dot for details.",
        "**Top Attackers** ranks sources by hits. **Ban** adds a local CrowdSec ban; **Auto-ban repeat offenders** (off by default) bans a source for 90 days once it reaches the threshold of blocked attempts in 24 h or ports in 60 min. Neither is reported to the community list.",
        "The globe button's colour is the address's severity on the router's copy of the community list (medium+); your browser never asks tuxwall.org about an address.",
        "Source addresses are located with the local DB-IP Lite database (nothing is sent out; IP Geolocation by DB-IP, db-ip.com, CC BY 4.0); country outlines are Natural Earth (public domain).",
        "**Hits Over Time** shows Live, 1 h, 24 h or 7 d; click a bar to open that window on the Timeline."
      ],
      "ask": "Summarise the attacks on this page: who is hitting me, is anything unusual, and should I ban anyone?",
      "a": "t-security"
    },
    "security/local": {
      "s": "Device monitoring: what your LAN, VLAN and VPN devices connect to, checked against threat intelligence and IDS alerts.",
      "p": [
        "Nothing is installed on the devices: Zeek connections and DNS lookups are compared with threat lists, and Suricata alerts are tied to the device involved.",
        "**Silence** rules keep known chatty apps out of health, Flagged and alerts (findings are still recorded). Behaviour detectors start in **Shadow** mode: review for about a week, then switch one On.",
        "Threat lists download every 6 hours, and only these downloads leave the router. URLhaus and ThreatFox need a free abuse.ch Auth-Key, stored root-only.",
        "Results show on Clients (Health column) and in Device threats; push alerts are set in System › Alerts › Device alerts."
      ],
      "ask": "Review my device threats and detector findings: which are real problems, and which are noise I can silence?",
      "a": "t-local"
    },
    "security/timeline": {
      "s": "One stream of Suricata, CrowdSec, honeypot, canary, Tripwire, firewall and incident events, repeat offenders grouped.",
      "p": [
        "Filter by severity and source, pick a time range (or **From – to**), and **Group by attacker** for one story per source.",
        "A bar on Attacks › Hits Over Time opens exactly its window here.",
        "If a source couldn't be read, a note says the list is partial."
      ],
      "ask": "Walk me through the security timeline for the chosen time range: what happened, and does anything need action?",
      "a": "t-security",
      "ctx": [".tw-timeline .tl-range", ".tw-timeline .tl-summary"]
    },
    "security/tripwire": {
      "s": "A kill switch for confirmed intrusion-class events: it can cut the network off until you have investigated.",
      "p": [
        "Each check is **Off**, **Log only** (record + push) or **Block**; the master switch turns them all off and keeps the settings. Exclusions and thresholds keep false positives out; traffic from the router itself, loopback and deception ports never counts.",
        "**Medium** cuts internet access (forwarding to and from the WAN) while VPN→LAN, LAN↔VLAN and the router stay reachable; **High** cuts all forwarding and closes new connections from the internet to the router. Either way the router itself only reaches DNS, NTP, WAN DHCP and your push server.",
        "A block sends an urgent push first. A trip never restores itself: investigate (optionally in **recovery mode**, a timed window in which only the router may also reach the assistant's AI endpoints), then resolve with your admin password and the checklist.",
        "Every change is audited in `/var/log/tuxwall/tripwire-audit.log`."
      ],
      "ask": "Explain my Tripwire setup and recent events: is it set up sensibly, and could anything trip it by mistake?",
      "a": "t-tripwire"
    },
    "security/sensors": {
      "s": "What the passive sensors see: Suricata IDS alerts, Zeek notices and QUIC connections.",
      "p": [
        "Suricata and Zeek inspect a copy of the traffic and never sit in the forwarding path, so throughput is unaffected. Alerts are read live from `/var/log/suricata/eve.json` and Zeek's `notice.log`.",
        "Zeek notices cover scans, certificate anomalies, DNS oddities and protocol violations.",
        "QUIC: ordinary HTTP/3 shows a real SNI on port 443; odd ports with no SNI can be proxy or VPN tunnels worth a look."
      ],
      "ask": "Go through my recent Suricata alerts and Zeek notices: which matter, and which noisy rules could I suppress?",
      "a": "t-security"
    },
    "security/deception": {
      "s": "Decoys that catch scanners: a honeypot tarpit and canary services on the WAN. Nothing legitimate connects to them.",
      "p": [
        "The **honeypot** holds connections to classic scan ports on the WAN addresses (IPv4 + IPv6): at most 8 per source and 256 in total, 4 h each. The **canary** emulates SSH, VNC, MSSQL and Redis on the WAN IPv4; its firewall rules are open only while it listens.",
        "A catch is banned locally in CrowdSec for 1 year (honeypot: at the hit threshold, with auto-ban on; canary: any TCP interaction).",
        "**Community reporting is on by default**: catches go to tuxwall.org with the attacker IP, port/service and evidence only (the honeypot reports even with auto-ban off). Switch off **Report catches to the community** to keep them on this router.",
        "Never banned or reported: your LAN, VLAN and WireGuard addresses, the router's own and recent WAN addresses, protected infrastructure, and the DNS, NTP, gateway and mirror hosts the router depends on.",
        "**Both start off.** Turn the honeypot on from its card; an administrator installs the canary from its card (**Install canaries** downloads OpenCanary from PyPI and opens the decoy ports only after you confirm)."
      ],
      "ask": "Summarise what my honeypot and canary caught recently, and tell me whether my deception settings are sensible.",
      "a": "t-honeypot"
    },
    "security/integrity": {
      "s": "File-integrity monitoring with AIDE: checks the router's own files against a trusted baseline.",
      "p": [
        "It catches what network sensors can't: trojaned programs, changed firewall or DNS configs, anything modified on the router itself.",
        "A nightly check runs from `/etc/cron.daily`. **Run check** starts one now; a full check can take around 25 minutes, and the result appears here when done.",
        "**Update baseline** records every current file as trusted: only after you have reviewed the changes or after intended upgrades."
      ],
      "ask": "Explain my latest AIDE results: are the changed files expected (updates, my own edits) or suspicious?",
      "a": "t-security"
    },
    "security/traffic": {
      "s": "A live feed of firewall blocks, DNS blocks and allowed traffic, plus a tool that explains why something is blocked.",
      "p": [
        "Filter by All, FW Blocks, DNS Blocks or Allowed; **Pause** stops the 5 s refresh while you read.",
        "**FW Block**: ufw dropped an inbound packet (`/var/log/ufw.log`). **DNS Block**: a blocklist answered NXDOMAIN for a domain.",
        "**Diagnose Blocked Traffic**: enter an IP address or domain to see what, if anything, blocks it."
      ],
      "ask": "Something on my network can't connect: help me use this Traffic page to find out what is blocking it.",
      "a": "t-security"
    },
    "wireguard": {
      "s": "Your private VPN home: phones and laptops connect from anywhere through an encrypted WireGuard tunnel.",
      "p": [
        "Setup opens UDP port 51820 in the firewall, enables wg0 at boot and creates a first client config to scan. Clients use a full tunnel: all their traffic goes through this router.",
        "**Add Client** creates a peer with its own config: scan the QR code in the WireGuard app or download the .conf file. Private keys are shown only on demand; treat a config like a password.",
        "**Last Handshake** shows whether a client connected recently. The endpoint must be your public IP or a hostname (Dynamic DNS helps when the address changes)."
      ],
      "ask": "Check my WireGuard VPN: is it set up correctly, which clients connected recently, and is anything misconfigured?",
      "a": "t-wireguard"
    },
    "crowdsec/decisions": {
      "s": "CrowdSec's active decisions (bans) and where each one came from.",
      "p": [
        "**Origin** says who decided: CrowdSec's own scenarios, the CrowdSec community blocklist (CAPI), lists, or bans made from this dashboard.",
        "Click a source or a reason in **Active Bans at a Glance** to show only those bans in the table; **Expires** shows the time left, hover it for the exact time.",
        "Decisions expire on their own, except the permanent entries of your Custom Banlist, which CrowdSec re-applies.",
        "Bans stay on this firewall; only deception catches are ever reported to the tuxwall.org community list."
      ],
      "ask": "Explain my active CrowdSec decisions: where do they come from, and is anything unusual?",
      "a": "t-crowdsec"
    },
    "crowdsec/bouncers": {
      "s": "The bouncers that enforce CrowdSec's decisions, and the recent alerts that created them.",
      "p": [
        "A bouncer (remediation component) pulls decisions from CrowdSec and applies them, here in the firewall. **Last Pull** should be recent; an old one means new bans aren't enforced.",
        "**Recent Alerts** lists what CrowdSec's scenarios detected and the decision that followed."
      ],
      "ask": "Are my CrowdSec bouncers healthy and enforcing bans? Explain the recent alerts.",
      "a": "t-crowdsec"
    },
    "crowdsec/blocklist": {
      "s": "Your own ban list: permanent entries and timed bans.",
      "p": [
        "**Permanent**: file-backed 1-year bans that CrowdSec re-applies automatically.",
        "**Timed**: local decisions (for example 90 days) that expire on their own; timed bans from Top Attackers land here too.",
        "Bans here stay on this firewall: nothing is reported to the tuxwall.org community list, which is built only from canary and honeypot evidence."
      ],
      "ask": "Review my custom banlist: are there entries I can remove, or timed bans that should be permanent?",
      "a": "t-crowdsec"
    },
    "crowdsec/community": {
      "s": "The tuxwall.org community list: attacker addresses verified by TuxWall decoys.",
      "p": [
        "Filter by severity; **Ban all shown** adds local 90-day bans for the entries you see.",
        "**Use community bans** (off by default) keeps every listed address banned locally, synced every 10 minutes; it's in Security › Deception › Community.",
        "Reporting your own catches is a separate switch in the same place, on by default."
      ],
      "ask": "Explain the community ban list and whether I should turn on automatic community bans.",
      "a": "t-community"
    },
    "bandwidth/interfaces": {
      "s": "Throughput per interface: download above the line, upload below.",
      "p": [
        "Pick Live, 1 h, 24 h, 7 d or 30 d. Rates are sampled every 2 s from `/proc/net/dev`.",
        "A line flat at your plan's speed means the connection is full; Traffic Shaping keeps it responsive then.",
        "Top Downloaders and Clients break the traffic down per device."
      ],
      "ask": "Explain my interface throughput for the chosen range: any unusual peaks, and is my connection saturated?",
      "a": "t-bandwidth"
    },
    "bandwidth/top": {
      "s": "Devices ranked by traffic, for the direction and time range you pick.",
      "p": [
        "Pick Download, Upload or Total and Now, 1 h, 24 h or 7 d; hover a row for details, **Show all** lists every device.",
        "Traffic is counted per IP address in nftables and named from the DHCP leases."
      ],
      "ask": "Who used the most bandwidth in the chosen range, and is any of it unexpected?",
      "a": "t-bandwidth"
    },
    "bandwidth/clients": {
      "s": "Current rates and running totals per client IP address.",
      "p": [
        "Rates come from per-IP nftables counters on the prerouting hook and are named from the DHCP lease hostnames.",
        "Download and Upload are the current rates; Received and Sent are running totals.",
        "**Top talkers** ranks devices by those totals; click one to find it in the table. Click a network to show only its devices; the table is grouped by network, busiest first."
      ],
      "ask": "Which clients are using bandwidth right now, and does anything look unusual?",
      "a": "t-bandwidth"
    },
    "bandwidth/shaping": {
      "s": "CAKE traffic shaping keeps the connection responsive while it's busy; this is where you check that it works.",
      "p": [
        "The limits are yours: set download and upload 5–10 % under your line speed and Apply. TuxWall never changes them on its own; a suggestion from the tests is only applied when you click Apply and confirm.",
        "**Is shaping working?** Latency should stay flat while the line is busy. **Queue health** shows traffic per class, queue delay and drops.",
        "**Bufferbloat tests**: With shaping measures through the shaper (gentle, any time); Line speed lifts shaping for about a minute and asks first.",
        "The built-in engine uses Cloudflare's speed test (tops out around 1 Gbit/s); Ookla is optional, installed separately, and its licence is accepted once."
      ],
      "ask": "Explain what the Traffic Shaping page shows and whether my shaping is working.",
      "a": "t-shaping",
      "ctx": ["#sqm-status", "#sqm-sum", "#sqm-lat", "#sqm-drops"]
    },
    "system/status": {
      "s": "The router itself: hardware, operating system, resources and network interfaces.",
      "p": [
        "System Info is read live; memory, disk or temperature that stay high slow everything down.",
        "**Network Interfaces** lists every kernel interface with its state and addresses, including VLANs, WireGuard and virtual ones.",
        "Roles (WAN, LAN, extra networks) are managed on the Interfaces page."
      ],
      "ask": "Give me a health check of the router's hardware and operating system from this page.",
      "a": "t-system"
    },
    "system/alerts": {
      "s": "Every incident the router raised, open and resolved, and how you are notified.",
      "p": [
        "Same store as the bell: up to 400 incidents (open ones are always kept); dismissing one in the bell removes it here too. **Push** shows what happened to the notification.",
        "**Notifications**: incidents always appear in the bell; ntfy or webhook pushes are optional and only sent at or above the minimum severity. A web server (nginx) outage is sent as a push only.",
        "**Device alerts** use the same channels (they need Send external notifications) but not its minimum severity; at most 10 detection alerts per hour.",
        "**Alert types**: Push + dashboard, Dashboard only or Off per alert; some safety alerts can be kept off the phone but not switched off. Plugins add their own while installed and enabled."
      ],
      "ask": "Summarise my open and recent alerts, and check whether my notification settings will actually reach me.",
      "a": "t-alerts"
    },
    "system/maintenance": {
      "s": "Operating system updates, the state of the system services, and reboot.",
      "p": [
        "**Check for updates** refreshes the package lists; **Install updates** installs what is ready. The update runs on its own: you can leave the page, and a dashboard restart in the middle does not interrupt it. The result stays until you dismiss it.",
        "**Arriving later** are updates Ubuntu releases in stages (phased): the router gets them when its turn comes, nothing to do. **Held back** are updates apt will not install on its own.",
        "If the installer asks something, the question appears on the page; one nobody answers within 10 minutes gets the default answer. **Options** decides what happens to configuration files you changed. **Finish interrupted installation** appears when an earlier run left packages half installed.",
        "**System Services** shows each unit's state; editing a service's config makes a backup of the file first and restarts the service.",
        "**Reboot** takes the dashboard and the network offline for about a minute."
      ],
      "ask": "Are there pending updates or failed services on my router, and is now a good time to update?",
      "a": "t-system"
    },
    "system/plugins": {
      "s": "Optional features that run as isolated plugins, and the ones you can install.",
      "p": [
        "Each plugin backend runs in its own unprivileged worker; its credentials stay on the router.",
        "Installing fetches the source from GitHub and pins its files by content hash. If the files on disk change, the plugin is refused until you review them and **Pin files** again.",
        "Only install code you trust. **Uninstall** removes the plugin, its settings and any stored credentials."
      ],
      "ask": "Review my plugins: are they up to date, pinned and working, and which available ones would be useful for me?",
      "a": "t-plugins"
    },
    "backups/archives": {
      "s": "Create a backup now and manage every archive on the router.",
      "p": [
        "A backup is one root-only archive of the router's configuration (network, DHCP, DNS, firewall, VPN, sensors, the dashboard and its state) plus package lists and a firewall dump. Databases, logs and caches aren't included.",
        "Every archive carries SHA256SUMS so it can be verified; pinned backups are never pruned.",
        "Archives contain secrets: never share one as it is. Share a sanitized export (Settings tab) instead."
      ],
      "ask": "Check my backups: are they recent, verified and complete enough to restore this router?",
      "a": "t-backups"
    },
    "backups/schedule": {
      "s": "Automatic backups, how many are kept, the USB copy and encryption.",
      "p": [
        "Scheduled runs capture everything and never overlap a manual one; if the router was off at that time, the backup runs shortly after it starts. A failed run opens an incident.",
        "Retention keeps the newest backup of each of the last 7 days, 4 weeks and 3 months; the newest backup and pinned ones are never deleted.",
        "With a passphrase, downloads and USB copies are encrypted (GnuPG AES-256); archives on the router stay unencrypted and root-only. Keep one copy off this machine."
      ],
      "ask": "Is my backup schedule, retention and off-box copy (USB, encryption) good enough?",
      "a": "t-backups"
    },
    "backups/restore": {
      "s": "Look inside a backup and restore single files, a selection or a whole service.",
      "p": [
        "**Upload & examine** opens a .tar.gz (or encrypted .tar.gz.gpg) from another computer without restoring anything.",
        "Every restore shows a preview first. The current files are copied to `/var/lib/tuxwall/backups/pre-restore/`, each write is atomic, and sensitive files ask a second time.",
        "A restore doesn't restart services: restart them (System › Maintenance) or reboot when you're ready."
      ],
      "ask": "Help me restore safely: which files would change, and what should I restart afterwards?",
      "a": "t-backups"
    },
    "backups/settings": {
      "s": "The backup age warning, sanitized exports and the log of backup activity.",
      "p": [
        "One age threshold drives the sidebar badge, the Overview tile and the incident; a failed backup raises an incident right away.",
        "A **sanitized export** holds only config files, with private keys, tokens, passwords, API keys, webhook URLs and plugin secrets removed, and is scanned again before it's written. Good for support; it can't fully restore this router.",
        "**Backup activity** shows who created, restored, pinned or deleted what."
      ],
      "ask": "Explain my backup settings and recent backup activity: is anything wrong?",
      "a": "t-backups"
    },
    "logs": {
      "s": "The router's system journal: kernel, service and firewall messages in one place.",
      "p": [
        "Pick a source, a minimum level and how many lines; **Live** and Auto-refresh follow new lines as they arrive.",
        "Warnings and errors are where to start when something misbehaves; **Copy** puts the shown lines on the clipboard.",
        "The log can contain addresses and device names: check before you share it."
      ],
      "ask": "Look at the recent log lines for the chosen source: are there errors or warnings I should act on?",
      "a": "t-logs"
    },
    "ai": {
      "s": "The AI assistant (opencode) works with shell and file access on this router; every command or edit needs your approval.",
      "p": [
        "Pick the model under **Models & providers**; a local model keeps your prompts on your own network.",
        "**Session Usage** shows tokens, cost and messages of the current session; **Browse sessions** reopens earlier ones.",
        "The **Ask AI** links across the dashboard open the side panel with a question and the page's context filled in."
      ],
      "ask": "What can you do for me on this router, and how do approvals keep me in control?",
      "a": "t-ai"
    },
    "settings/appearance": {
      "s": "Pick the dashboard's theme, or install your own.",
      "p": [
        "A custom theme is a .json file; uploaded themes are stored on the router and available from any browser.",
        "**Show theme file format** explains the keys a theme file needs."
      ],
      "ask": "Explain the TuxWall theme file format and help me make a custom theme.",
      "a": "t-settings"
    },
    "settings/avatar": {
      "s": "Your picture in the header's account menu.",
      "p": [
        "Choose a square PNG, JPG or WebP: it is cropped and resized in your browser, then saved on this device.",
        "Because it's kept in this browser, other browsers keep showing your initial until you set it there too."
      ],
      "ask": "Where is my dashboard avatar stored, and why doesn't it show in another browser?",
      "a": "t-settings"
    },
    "settings/map": {
      "s": "Your router's location: the target on the attack maps.",
      "p": [
        "Enter the latitude and longitude of your gateway; the maps centre on it and the attack arcs end there.",
        "Rough, city-level coordinates are enough. Without a location the maps use a default point."
      ],
      "ask": "How do I find my router's latitude and longitude, and how precise does it need to be?",
      "a": "t-settings"
    },
    "settings/users": {
      "s": "Dashboard accounts: who can sign in, and what they may do.",
      "p": [
        "**Viewer** is read-only; **Admin** has full control, including Logs, Settings, plugins and the AI assistant.",
        "A disabled account can't sign in until it's enabled again; the 2FA column shows who protects their sign-in.",
        "**Change password** changes your own; passwords need at least 8 characters."
      ],
      "ask": "Review the dashboard accounts: roles, 2FA, and anything I should tighten.",
      "a": "t-settings"
    },
    "settings/security": {
      "s": "Sign-in protection with two-factor authentication, and HTTPS for the dashboard.",
      "p": [
        "**2FA** asks for a code from an authenticator app after your password; turning it off needs your password and a current code.",
        "**HTTPS** uses a certificate from this router's own certificate authority (CA): trust the CA once per device and the browser warning goes away."
      ],
      "ask": "Is my dashboard sign-in secure enough (2FA, HTTPS), and what should I improve?",
      "a": "t-settings"
    }
  }/*end-help-notes*/;

  const HELP_BASE = "https://tuxwall.org/help.html#";
  const KEY = "tw.help.";
  // the card-head icon style (24 px grid, 1.8 stroke): circle + "i"
  const ICON = '<svg class="tw-help-ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.6h.01"/></svg>';
  const built = [];
  let seq = 0;

  function isOpen(id) { try { return localStorage.getItem(KEY + id) === "1"; } catch (_) { return false; } }
  function remember(id, open) {
    try { if (open) localStorage.setItem(KEY + id, "1"); else localStorage.removeItem(KEY + id); } catch (_) { /* private mode */ }
  }

  // **bold** and `code` -> elements; everything else stays text
  function rich(el, text) {
    String(text == null ? "" : text).split(/(\*\*[^*]+\*\*|`[^`]+`)/).forEach((part) => {
      if (!part) return;
      if (/^\*\*[^*]+\*\*$/.test(part)) { const b = document.createElement("b"); b.textContent = part.slice(2, -2); el.appendChild(b); }
      else if (/^`[^`]+`$/.test(part)) { const c = document.createElement("code"); c.textContent = part.slice(1, -1); el.appendChild(c); }
      else el.appendChild(document.createTextNode(part));
    });
    return el;
  }
  const plain = (s) => String(s == null ? "" : s).replace(/\*\*|`/g, "");
  const clean = (s) => String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  // context never carries secrets: inputs are not read at all, and anything key- or token-like is dropped
  const SECRETISH = /token|secret|passw|private|psk|api[ _-]?key|auth-?key|bearer/i;
  const KEYISH = /[A-Za-z0-9+/_-]{32,}={0,2}/;
  function safe(s, max) {
    s = clean(s);
    if (!s || s === "—" || SECRETISH.test(s) || KEYISH.test(s)) return "";
    return s.length > (max || 80) ? s.slice(0, (max || 80) - 1) + "…" : s;
  }
  const shown = (el) => !!(el && el.offsetParent !== null);
  // the text a user sees (segmented buttons carry a long and a short label; one is display:none)
  function seenText(el) {
    let t = "";
    el.childNodes.forEach((c) => {
      if (c.nodeType === 3) t += c.textContent;
      else if (c.nodeType === 1 && !c.matches("svg, .fw-chip-n, .badge, [aria-hidden='true']") && getComputedStyle(c).display !== "none") t += seenText(c);
    });
    return t;
  }

  function where(box) {
    const view = box.closest(".view");
    const nav = view && document.querySelector('.nav-item[data-view="' + (view.dataset.pluginView ? "plugin:" + view.dataset.pluginView : view.id.replace(/^view-/, "")) + '"]');
    let label = nav ? clean((nav.querySelector("span") || nav).textContent) : clean((document.getElementById("page-title") || {}).textContent);
    if (!label) label = "Dashboard";
    const tab = view && view.querySelector(".fw-subtabs .fw-subtab.active");
    if (tab) {
      const t = tab.cloneNode(true);
      t.querySelectorAll("svg, .badge, .tab-badge, .fw-chip-n, [aria-hidden='true']").forEach((x) => x.remove());
      if (clean(t.textContent)) label += " › " + clean(t.textContent);
    }
    return label;
  }

  // live, non-secret page state: stat cards, chosen segments / filters, table row counts, listed status elements
  function liveState(box, sels) {
    const view = box.closest(".view") || document;
    const pane = box.parentElement || view;
    const out = [];
    view.querySelectorAll(".stat-card").forEach((c) => {
      if (!shown(c)) return;
      const v = c.querySelector(".stat-value"), l = c.querySelector(".stat-label");
      if (!v || !l) return;
      const lt = l.cloneNode(true);
      lt.querySelectorAll("span").forEach((x) => x.remove());
      const lab = safe(lt.textContent, 40), val = safe(v.textContent, 40);
      if (lab && val) out.push(lab + ": " + val);
    });
    pane.querySelectorAll('[role="radiogroup"], [role="tablist"].fw-chip-row, .fw-chip-row').forEach((g) => {
      if (!shown(g)) return;
      const on = g.querySelector('[aria-checked="true"], .fw-chip.active, .active');
      if (!on) return;
      const t = safe(seenText(on), 30);
      const name = safe(g.getAttribute("aria-label") || "", 30);
      if (t && !/^all$/i.test(t)) out.push((name ? name + ": " : "") + t);
    });
    pane.querySelectorAll("table").forEach((t) => {
      if (!shown(t) || !t.tBodies[0]) return;
      const rows = [...t.tBodies[0].rows].filter((r) => r.cells.length > 1 && !r.querySelector(".empty"));
      const card = t.closest(".card, .wifi-card");
      const h = card && card.querySelector("h2");
      const name = safe(h ? h.textContent : "", 40);
      if (name) out.push(name + ": " + rows.length + " row" + (rows.length === 1 ? "" : "s") + " shown");
    });
    (sels || []).forEach((s) => {
      let el = null;
      try { el = document.querySelector(s); } catch (_) { return; }
      if (!shown(el) || el.closest("form, .modal")) return;
      const t = el.tagName === "SELECT" ? safe(el.selectedOptions[0] ? el.selectedOptions[0].textContent : "", 40) : safe(el.textContent, 100);
      if (t) out.push(t);
    });
    const seen = new Set();
    return out.filter((x) => !seen.has(x) && seen.add(x)).slice(0, 14);
  }

  function contextFor(box, o) {
    if (typeof o.askContext === "function") { try { return clean(o.askContext()); } catch (_) { return where(box); } }
    if (typeof o.askContext === "string" && o.askContext.trim()) return clean(o.askContext);
    const st = liveState(box, o.ctx);
    const s = where(box) + (st.length ? " — page state: " + st.join("; ") : "");
    return s.length > 700 ? s.slice(0, 699) + "…" : s;
  }

  function fillAsk(rec) {
    const slot = rec.box.querySelector(".tw-help-ask");
    if (!slot || slot.firstChild || !rec.o.askText || typeof window.twAskButton !== "function") return;
    let b = null;
    try {
      b = window.twAskButton({ text: rec.o.askText, context: () => contextFor(rec.box, rec.o), title: "Ask AI about this page", onAsk: rec.o.onAsk });
    } catch (_) { b = null; }
    if (b) slot.appendChild(b);
  }

  function twHelpNote(o) {
    o = o || {};
    const id = String(o.id || "note-" + (seq + 1)).slice(0, 80);
    const uid = "twh-" + id.replace(/[^a-z0-9]+/gi, "-") + "-" + (++seq);
    const box = document.createElement("div");
    box.className = "bl-note tw-help";
    box.dataset.helpId = id;
    box.innerHTML = '<div class="tw-help-row">' + ICON + '<p class="tw-help-sum"></p>' +
      '<span class="tw-help-acts"><span class="tw-help-ask"></span>' +
      '<button type="button" class="tw-help-more" aria-expanded="false" aria-controls="' + uid + '">' +
      '<span class="tw-help-more-t">More</span><span class="tw-help-chev" aria-hidden="true">▸</span></button></span></div>' +
      '<div class="tw-help-body" id="' + uid + '" role="region"><div class="tw-help-in"><ul class="tw-help-pts"></ul></div></div>';
    const sum = box.querySelector(".tw-help-sum");
    rich(sum, o.summary || "");
    sum.title = plain(o.summary || "");
    const body = box.querySelector(".tw-help-body");
    body.setAttribute("aria-label", "About this page");
    const ul = box.querySelector(".tw-help-pts");
    (Array.isArray(o.points) ? o.points : []).slice(0, 6).forEach((p) => ul.appendChild(rich(document.createElement("li"), p)));
    const anchor = o.helpAnchor && String(o.helpAnchor).replace(/^#/, "");
    if (anchor && /^[\w-]+$/.test(anchor)) {
      const a = document.createElement("a");
      a.className = "tw-help-link";
      a.href = HELP_BASE + anchor;
      a.target = "_blank";
      a.rel = "noopener";
      a.textContent = "Read more on tuxwall.org";
      box.querySelector(".tw-help-in").appendChild(a);
    }
    const btn = box.querySelector(".tw-help-more");
    const set = (open) => {
      box.classList.toggle("open", open);
      btn.setAttribute("aria-expanded", open ? "true" : "false");
      btn.querySelector(".tw-help-more-t").textContent = open ? "Less" : "More";
      btn.title = open ? "Hide the details" : "Show what this page is for and how to use it";
    };
    set(isOpen(id));
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      const open = !box.classList.contains("open");
      set(open);
      remember(id, open);
    });
    const rec = { box, o };
    built.push(rec);
    fillAsk(rec);
    return box;
  }

  function fromRegistry(key) {
    const h = HELP[key];
    if (!h) return null;
    return twHelpNote({ id: key, summary: h.s, points: h.p, askText: h.ask, helpAnchor: h.a, ctx: h.ctx });
  }

  function hydrate(root) {
    (root || document).querySelectorAll(".tw-help-slot[data-help]").forEach((slot) => {
      const note = fromRegistry(slot.dataset.help);
      if (!note) return;
      note.dataset.help = slot.dataset.help;
      slot.replaceWith(note);
    });
  }

  window.twHelpNote = twHelpNote;
  window.twHelpNotes = { hydrate, ids: () => Object.keys(HELP), get: (k) => HELP[k] || null };
  hydrate(document);
  // Ask AI appears once the role is known (twAskButton returns null for viewers and before sign-in)
  document.addEventListener("tw:role", () => {
    if (built.length > 400) for (let i = built.length - 1; i >= 0; i--) if (!built[i].box.isConnected) built.splice(i, 1);
    built.forEach(fillAsk);
  });
  document.addEventListener("tw:view", () => setTimeout(() => hydrate(document), 0));
})();
