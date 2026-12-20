# Dev tools

Static checks that catch the two bug classes that each took the live
dashboard down during 3.0.6 development. Run both before any deploy of the
dashboard files — the deploy script on the maintainer's router runs them
automatically before restarting services.

## boot-check.js — browser boot simulation

```bash
TW_STAGE=/var/www/html TW_JS=/var/www/html/scripts/dashboard.js node tools/boot-check.js
```

Executes the real `dashboard.js` against the real `index.html` with a
stub DOM that models the browser faithfully in two ways that matter:

1. **Parse order** — at script-load time only markup *above* the
   `<script src="dashboard.js">` tag exists. Element IDs placed after the
   script resolve to `null` (this shipped once and killed the login gate,
   logout, and the whole init chain).
2. **DOMContentLoaded** — the real `init()` chain runs to completion; a
   null `addEventListener` or missing element crashes here instead of in
   every user's browser.

Passes when it prints `DOMContentLoaded INIT CHAIN COMPLETED CLEAN`.

## py-name-check.py — module-level name-order check

```bash
python3 tools/py-name-check.py includes/api_server.py collector/tuxwall-collector.py
```

Flags module-level statements that reference names defined later in the
file (`NameError` at import → systemd crash loop; `py_compile` cannot
catch these). Exit 1 on any violation.

## The third check

`python3 -m py_compile` / `node --check` still matter (syntax). The three
together: syntax, import-time names, boot-time DOM — each one catches what
the others can't.

## backup_safety_check.py — backups module (CI)

```bash
python3 tools/backup_safety_check.py                 # pure tests in a temp root
sudo python3 tools/backup_safety_check.py --live     # + sanitize the newest real backup in memory
```

Checks `www/includes/backups.py`: catalog vs `system-backup.sh`, item size
estimates, retention (7 daily / 4 weekly / 3 monthly, newest + pinned kept),
persisted job state and the `backup:failed` incident, the sanitized export
against a synthetic archive containing every known leak type (and, with
`--live`, every secret value of the real archive), upload limits, and the
single-file restore (preview, atomic write, permissions, pre-restore copy,
symlink refusal, strict second confirm, firewall routing, audit log).

## tripwire_check.py — tripwire engine (CI)

```bash
python3 tools/tripwire_check.py
```

Loads `pkg/usr/local/sbin/tuxwall-tripwire` with `TUXWALL_TRIPWIRE_ROOT`
pointing at a temp dir: every path is remapped, the firewall is stubbed
(rules are only recorded) and pushes go to a file. Checks the eve.json
pre-filter and event normalisation, `evaluate()` per mode and deception-port
absorption, config schema v2 (v1 migration to Log only - never Block -,
validation, confirm gate for arming Block, block strength frozen while
tripped, audit), per-check actions, exclusions (router/loopback, the two
real false positives, WAN-only, CIDRs, signature ids), thresholds, the Test
path (no side effects), the event history (hook, filters, 90-day / size
retention, one-time import of tripwire.log), the lockdown rule plan (high mode keeps WAN DHCP, IPv6 ND and
replies to router-opened connections above the DROP), enforce/lift
idempotence, push dedupe + summary, push-before-enforce, the state lock
(threads + processes), set-mode/resolve audit and the "still tripped"
warning, eve rotation (rename, copytruncate, oversized lines), the kernel
follower, watcher death, and a short daemon run (heartbeats, disabled mode
stops the watchers, re-enforcement, CLI resolve). Real iptables rules are
validated separately inside a throwaway `ip netns` (never on a live
firewall): run the engine with `TUXWALL_TRIPWIRE_ROOT=<tmp>` plus
`TUXWALL_TRIPWIRE_NETNS=<ns>`.

Recovery mode (phase 4) in the same sandbox: allowlist building from the
opencode config / model catalog / alerts.json (LAN servers = local models,
plain HTTP never allowlisted, no key material), the OUTPUT rule plan (v4+v6,
REJECT last, DNS only from the resolver uid, ipset match), the state machine
(start only while tripped, durations, extend cap, re-apply after a flush,
refresh, expiry back to the full block, end, a new blocking event closes the
window, restart persistence via `enforce` and the daemon), the unbound
runtime-zone handling (fake control channel: owner zones never overridden, a
pre-existing root zone left alone), the stub DNS client (CNAME + compression),
the incident brief (trip details, no secrets) and the restore checklist.

## tripwire_netns_check.py — recovery firewall + DNS in namespaces (root, manual)

```bash
sudo python3 tools/tripwire_netns_check.py
```

Not in CI. Builds three throwaway namespaces (router / WAN / LAN, veths
created inside them), a WAN DNS stub, TLS endpoints, a LAN "local model" and
an unconfined copy of unbound as the router's resolver
(`tripwire_netns_helpers.py`), then runs the real engine inside the router
namespace for MEDIUM and HIGH: trip, recovery (allowed endpoints reachable
over v4+v6, denied names refused, denied IPs blocked, direct DNS blocked, LAN
still blocked, WAN->router closed in high), extend, expiry, end, daemon
re-apply after a flush + simulated unbound restart, daemon expiry, and
resolve (everything removed). Snapshots of the live iptables/ip6tables/ipset/
unbound zones before and after must match; the namespaces are always deleted.

## deception_check.py — deception layer (CI)

```bash
python3 tools/deception_check.py
```

Imports `www/includes/api_server.py` with every path remapped into a temp
dir, `subprocess.run` faked (cscli/ufw/ss/systemctl answered from fixtures)
and the collector transport stubbed — nothing is banned, opened or sent.
Covers the tarpit slot accounting (per-IP / total caps reserved before a
thread exists, thread-start failure, accept() errors), the `>=` threshold
with its once-per-source flag, bounded TTL maps, the LAN guard incl. the
delegated global IPv6 prefix, the never-ban guard on every ban/report path
(own/recent WAN, protected ranges, infrastructure IPs), cscli return codes,
retired SNMP/UDP evidence, the reporting switch + persistent retry queue
(no key on disk, 0600 atomic writes, backoff, restart), report categories,
the canary firewall plan (IPv4 only, grace before closing) and the cached
tail read of `opencanary.log`. A loopback load test (127.0.0.2, never the
WAN) proves one client cannot exceed the per-IP cap and fds stay bounded.

## canary_install_check.py — Install canaries (CI)

```bash
python3 tools/canary_install_check.py
```

The OpenCanary deployment shipped in the package
(`pkg/usr/local/share/tuxwall/scripts/opencanary/`, exactly five files, no
copy left in `scripts/`) and the dashboard's install job. Static checks of
`deploy-opencanary.sh` (pinned versions set once, the six `== n/6` steps in
step with `deception.CANARY_INSTALL_STEPS`, unit installed only after the
preflight, traps); its failure cleanup runs with stub `systemctl`/`ufw`
(disables only what it started, deletes only the WAN rules it added, removes
only a unit it created). The job runs a fake script in a temp dir (no
systemd-run): steps, success, failed preflight with its reason, failure
without ERROR, the one-job lock, the POST gates, the viewer snapshot, a job
orphaned by an API restart, the fixed systemd-run command; the preconditions
from fixtures. Nothing is installed, started or opened.

## allowlist_check.py — CrowdSec allowlists (CI)

```bash
python3 tools/allowlist_check.py
```

Imports `www/includes/api_server.py` with `subprocess.run` replaced by a fake
CrowdSec (in-memory allowlists answering `cscli allowlists list/add/remove/create`
and `decisions delete`; documentation addresses only). Covers value / comment /
expiry / list-name validation, the 0.0.0.0/0 and ::/0 refusal, broad ranges
needing `confirm_broad`, lifting the bans an entry covers (`--range X
--contained`) while reporting broader range bans, the lock-out detection on
removal (browser address, LAN/VLAN/VPN, router and WAN addresses,
infrastructure, protected ranges) with `confirm_lockout`, list creation, the
cached network set (background refresh, invalidated after a change, expired
entries ignored), and the deception guard, manual bans and the report queue
honouring it.

## route_permission_check.py — who may reach every API route (CI)

```bash
python3 tools/route_permission_check.py              # coverage + full matrix (~7 s)
python3 tools/route_permission_check.py --mutants    # + mutation self-test (CI runs this)
python3 tools/route_permission_check.py --dump       # print every observed status
python3 tools/route_discovery.py                     # just the discovered route list
```

- `route_discovery.py` finds the routes with the AST: every `do_<METHOD>` of
  the handler class and every helper the request path is passed to
  (`path ==`, `path in (...)`/constants, `path.startswith(...)`, `re.match`
  on the path - alternations expanded - and dict dispatch). Helpers,
  constants and dispatch tables in the sibling modules api_server.py imports
  count too (`_mod.fn(self, path)`, `path in _mod.ROUTES`, `from mod import
  TABLE`; 3.6.0 split), checked by `route_discovery.py --self-test` on a
  synthetic tree. Coverage is measured against a crude grep of `"/api/..."`
  literals in api_server.py and those modules; uncovered literals
  need a reason in `route_policy.NOT_ROUTES` (the opencode agent's upstream
  paths) and coverage must stay >= 95 %.
- `route_policy.py` is the table: `PUBLIC`, `TOKEN_AUTH`, `VIEWER_OK`,
  `AGENT_TOKEN_OK`, `CSRF_EXEMPT`, `NO_ORIGIN_OK` / `ORIGIN_REQUIRED` /
  `NO_ORIGIN_DEFAULT`, `HANDLER_MAY_REFUSE`, `COOKIE_CASES`; one-line reason
  per entry, `REVIEW:` marks behaviour waiting for an owner decision.
  Anything not listed is admin-only + CSRF-checked; a route that behaves
  otherwise fails with "classify ... in tools/route_policy.py".
- `api_harness.py` (shared with `auth_gate_check.py`) serves the real
  Handler on loopback with a scratch auth.json, real sessions and token files,
  and a fail-closed sandbox installed before the module loads: subprocesses,
  signals, writes/renames/chmods outside the scratch dir, DNS and every
  connection except to the harness raise `SideEffectBlocked` and are recorded
  per request. Refused requests must not have attempted any; admin requests
  that get past the gates are stopped there (they show up as 500s - fine,
  the suite only tests the gates).
- Matrix per route: no session, viewer, admin + same Origin, and for POSTs a
  foreign Origin, `Origin: null`, a foreign Referer, another port on the same
  host and no Origin at all; the agent read token; PUT/DELETE/PATCH/OPTIONS/
  HEAD -> 501; unknown paths; path spellings (`//`, case, `%xx`, `/./`,
  `..`, `;`) of admin-only GETs; Host/Origin parsing (IPv6 literals);
  JSON-only, traceback-free unauthenticated answers; session cookie flags.
- HTTPS (3.3.6): `COOKIE_CASES` cover `Secure` over TLS (X-Forwarded-Proto
  https from the loopback proxy only; a 4th element = another peer address,
  checked on `_session_cookie_value` directly) and the logout cookie; https
  Origins are accepted like http ones while `SAME_HOST_OTHER_PORT` is
  "accept" (flip it once scheme+port are compared).

## route_inventory_check.py — what every API route answers (CI)

```bash
python3 tools/route_inventory_check.py              # compare with tools/fixtures/route_inventory.json (~3 s)
python3 tools/route_inventory_check.py --self-test  # + broken copies must be caught (CI runs this)
python3 tools/route_inventory_check.py --stability  # run twice, list requests that differ
python3 tools/route_inventory_check.py --record     # rewrite the golden file (review the diff)
```

The safety net for splitting `api_server.py` into modules: a pure move of
code must not change the golden file. Every discovered route (plus every case
already recorded, so routes that leave api_server.py keep being requested) is
sent through the real Handler (`api_harness.py`) as no session, viewer and
admin (POSTs: same Origin, body `{}`). Recorded: status, content type, the
JSON shape (keys and value types, never values), the normalised `error` text,
and the commands, writes, connections and binds the request attempted.

The run is hermetic, so the file is the same on every machine: reads outside
the repo, the scratch dir and Python's own library dirs fail with
FileNotFoundError (an empty host); users/groups, uid, hostname, uname, CPU
count and load are fixed; DNS fails; the clock is virtual (request n runs at
2031-01-01 00:00 UTC + n hours, so TTL caches are cold and dates never drift;
sleeps advance it); writes, signals, network connections and binds are blocked
by the harness sandbox. The plugin host reads two fixture plugins
(`tools/fixtures/inventory-plugins`: `demo` correctly pinned, `tampered`
refused; reported root-owned 0644/0755 whatever the checkout has; re-pin
after an edit with `--pin-fixtures`). Commands are faked twice, each mode in its own child
process: `absent` (every command missing) and `ok` (every command succeeds
with empty output). The self-test applies a removed helper (NameError after a
move), a moved module missing an import, a renamed response key and a dropped
route; each must change the inventory, an unmodified copy must not. A new route fails until it is
recorded; a planned behaviour change needs `--record` and the reviewed diff in
the same commit.

## api_server_usage.py — who uses api_server.py, through which names (CI)

```bash
python3 tools/api_server_usage.py           # the map (markdown); --json for JSON
python3 tools/api_server_usage.py --check   # CI
```

AST only. Lists the Python users (imports, loads by path, the harness's
`.mod`), the module names each reads and replaces (monkeypatch points), the
checks that read `api_server.py` as text, and every other file naming it
(deploy lists, package scripts, docs). `--check`: every name a user reads or
replaces is still a module-level name of api_server.py; a replaced name must
be defined there, not only re-exported from a split-out module (the patch
would no longer reach the code that uses it); and the source contracts hold:
the cloudflared plugin's setup-helper.sh execs `_plugin_hash_skip`,
`_plugin_content_hash`, `PLUGIN_CONFIG_FILE`, `PLUGIN_PIN_FILE` and
`PLUGIN_HASH_V` out of api_server.py's AST, and tuxwall-tripwire-restore seds
the `TUXWALL_VERSION = "..."` line.

## https_check.py — dashboard HTTPS (CI)

```bash
python3 tools/https_check.py
```

`www/includes/https_tls.py` (the `tuxwall-tls` helper) against scratch trees:
real openssl for the per-router CA (uniqueness, name constraints - a leaf for
another website signed by it must not verify), the server certificate (SANs
from `ip -j addr` fixtures with private/documentation addresses, 0600 keys,
<= 398 days, re-issue on SAN change / near expiry / CA change / force), the
nginx snippet render (443 listeners, redirect + exceptions, escape hatch,
HSTS, http2 syntax per nginx version), the owner-managed decision matrix,
refresh transactions (nginx -t failure puts certificate + snippet back,
settings rolled back), sockets (another program on 443, reload that kept
address-bound sockets -> restart), real `nginx -t` in a scratch prefix with
loopback stand-ins (incl. the fatal duplicate default_server the detection
prevents and a missing address), the postinst `https_setup`/`https_fw_allow`
with fake ufw/helper, package wiring and the firewall guard's 443 rule.
Security headers: no `location` in the package site, the `nginx/` templates
or the rendered snippet sets an `add_header` that would drop the server-level
X-Frame-Options / X-Content-Type-Options / Referrer-Policy / HSTS (nginx does
not inherit them then), and a real nginx on loopback serving the site +
snippet sends them on `/`, `/index.html`, static files, 404s and the CA
download over http and https (HSTS on https only); the 3.3.5 site fails it.
Upgrade notice: the postinst `https_announce` writes `/var/lib/tuxwall/https-announce`
only on an upgrade that turned TuxWall HTTPS on (not fresh installs, owner-managed
setups, HTTPS already on, HTTPS off), the API shows it while HTTPS is served,
dismiss removes it; banner wiring in the dashboard.

## custom_blocklist_check.py — custom banlist sync (CI)

```bash
python3 tools/custom_blocklist_check.py
```

Imports `www/includes/api_server.py` with the banlist file in a temp dir and
`subprocess.run` replaced by a fake CrowdSec (an in-memory decision table
answering `cscli decisions list/import/delete/add`). Covers file parsing
(comments, invalid/non-global lines, duplicates, unreadable file), reading
the live bans (longest per value; expired, other-scenario and non-ban
decisions ignored), the pure diff (add, refresh after 20 days, remove,
protected CDN ranges, IPv6 notation), the mass-removal guard, dry-run (no
writes), one import for all adds, exact-value deletes, a second sync being a
no-op, re-adding an active entry not duplicating its ban, and the remove
flow's re-sync. A sync that changes bans triggers one CrowdSec enforcement
pass (stubbed here).

## crowdsec_fw_check.py — CrowdSec bouncer enforcement (CI + root netns)

```bash
python3 tools/crowdsec_fw_check.py              # pure (CI)
sudo python3 tools/crowdsec_fw_check.py --netns # + real nft in a scratch namespace
```

`www/includes/crowdsec_fw.py`: bouncer config parsing (PyYAML and the
fallback parser, defaults, `.local` merge), synthetic `nft -j` tables (hook,
priority before ufw, policy, sets, counters, terse listings), decisions from a
temp SQLite store (longest ban per value, expired/simulated/non-ban skipped),
the re-time plan (elements a longer ban did not extend), the lapsed-element
plan, the Range-ban table (containment, overlaps, REJECT) and `reconcile()`
with a fake runner (dry run, per-element retry when an element vanished,
iptables mode removing a leftover range table, no DB = no writes). `--netns`
loads a bouncer-like table into namespace `twcsfw`, reconciles against real
nft (re-timed elements, atomic abort when an element vanished, Range table
written then removed) and checks the host's tables are unchanged.
firewall_safety_check.py covers the guard side (nft-mode invariants, nft
table ownership).

## bouncer_migrate_check.py — CrowdSec bouncer iptables → nftables upgrade (CI + root netns)

```bash
python3 tools/bouncer_migrate_check.py              # pure (CI)
sudo python3 tools/bouncer_migrate_check.py --netns # + real nft/iptables/ipset in a scratch namespace
```

`pkg/usr/local/sbin/tuxwall-bouncer-nft-migrate` (run by postinst on
upgrades): the config rendering is byte-identical to the installer's
`configure_bouncer` except that the deny action is kept; `.local`
overrides, `ipset list -t` counts, the 365-day timeout probe and the
readiness rule (configured hooks only, priority before ufw, >= 90 % of the old
ipset entries). The whole flow runs against a simulated host (systemctl, nft,
iptables, ipset answered from an in-memory model under a temp root): every
skip case (not installed, opt-out flag, already nftables, other modes, `.local`
override, bouncer stopped, nft unusable, capped timeouts, earlier failure,
owner switched back) changes nothing; the switch SIGKILLs the old bouncer,
never polls with neither backend enforcing, then removes CROWDSEC_CHAIN and
the ipsets; empty/short sets, a forward hook, priority 0 or a failed restart
restore the iptables config and remove the nft tables; config owner/mode,
0700/0600 backups, no API key in the log, a second run is a no-op, `--force`
retries. `--netns` (namespace `twbmig`) runs the probe and the readiness check
against real nft and removes a real CROWDSEC_CHAIN (two jumps) and ipset; the
host's nft tables, ipsets and iptables rules are compared before/after.

## kea_conf_check.py — Kea config with comments (CI)

```bash
python3 tools/kea_conf_check.py
```

`www/includes/kea_conf.py` and its users. Kea allows `//` and `#` line or
trailing comments and `/* */` blocks; the installer writes a `// Generated
by ...` header that strict `json.load` rejected (DHCP reservations returned
500 on fresh installs). Covers stripping only outside strings (URLs with
`//`, `#` in names, `/* */` and escaped quotes inside strings), the installer's
real `kea_json` output, header split and the one-time "Edited from the TuxWall
dashboard" mark (the installer keeps such a file on re-runs:
`kea_is_replaceable` is run in bash), the atomic write (owner/mode kept, no
temp file, idempotent, failed write leaves the file untouched), the API's
reservation add/edit/delete on a commented file (Kea reload stubbed, nothing
under /etc/kea opened), `topology._read_kea`, `assign_plan.r_kea` (header
kept, body-comment warning) and `fw_lint.kea_reservations`.

## pkg_scripts_check.py — maintainer-script decisions (CI)

```bash
python3 tools/pkg_scripts_check.py
```

Cuts the decision functions out of `pkg/DEBIAN/postinst` and runs them with
bash against a fake `systemctl`: the tripwire unit is enabled once by the
package (marker `/var/lib/tuxwall/.tripwire-enabled-once`) even when a legacy
v1 `tripwire.json` exists, an enabled unit is only marked, a unit the owner
disabled after the marker is never re-enabled, a failed enable leaves no
marker; the bouncer migration runs on upgrades only and never fails the
postinst; `prerm remove` forgets the marker only when it disables an enabled
unit. The radvd path migration (`radvd_migration`, temp root + fake
systemctl/radvd): /etc/radvd.conf copied to /etc/tuxwall/radvd.conf with its
mode, configtest before the drop-in, daemon-reload + restart, a second run is a
no-op; skipped without changes for a local script that writes /etc/radvd.conf
(e.g. a prefix-delegation sync), the opt-out file, a failing configtest, no
config; a restart failure puts the old setup back; fresh installs get the
drop-in for the new file. The installer's inline drop-in must equal the shipped
one. Also `bash -n` on postinst/prerm/postrm and STEP_TOTAL vs the steps.
The AI assistant step (`agent_setup_step`, 3.3.4) runs the setup script only
when the opencode binary is missing (never on an install that has it), honours
`/etc/tuxwall/no-agent` and turns every failure into a warning with the re-run
command; `agents_md_install` runs after it (the agent user exists by then) and
never clobbers an edited AGENTS.md.

## agent_setup_check.py — AI assistant install (CI)

```bash
python3 tools/agent_setup_check.py
```

Finding 8.3: 3.3.3 looked for `setup-opencode-agent.sh` but never shipped it,
so fresh apt installs had no assistant and `tuxwall-agent.service`
crash-looped. Packaging: every file the maintainer scripts, the installer and
the shipped units name under `/usr/local/share/tuxwall`, `/usr/local/sbin`,
`/usr/local/lib/tuxwall`, `/usr/share/tuxwall` and `/var/www/html/scripts`
is in `pkg/` or `www/` (executables 100755 in git), with a documented
not-shipped list. The setup script, sourced with `curl`/`uname` stubbed in a
temp dir: binary present -> no download; `uname -m` -> npm target (x64 /
x64-baseline without AVX2 / arm64, others skipped); the pinned version's
per-target SHA-256 is enforced, a mismatch, an override version without
`TUXWALL_OPENCODE_SHA256` or an archive without the binary installs nothing;
offline -> rc 2 with the re-run command; no pipe-to-shell; config/unit
install-if-absent; web root only with `TUXWALL_AGENT_EDIT_WEBROOT=1`. The
`/usr/lib/systemd/system/tuxwall-agent.service.d/10-installed.conf` drop-in
skips the unit while the binary it starts is missing; the API answers
`installed:false` with the install command; `bash -n` on the script and the
installer.

## unit_paths_check.py — tuxwall.service writable paths (CI + root sandbox)

```bash
python3 tools/unit_paths_check.py                 # static (CI)
sudo python3 tools/unit_paths_check.py --sandbox  # + real systemd sandboxes
```

The API runs under `ProtectSystem=full` (`/etc`, `/usr`, `/boot` read-only
for it and for every command it runs, ufw included) and may write only the
`ReadWritePaths` of `tuxwall.service` and its drop-ins
(`tuxwall.service.d/20-writable-paths.conf`). The VM test found the firewall
snapshot rollback failing with EROFS on `/etc/default/ufw.tuxwall-tmp`.
Static: the effective list (systemd semantics: unit + drop-ins) covers the
write-site audit `WRITES` (partly read from the modules' own constants:
`fw_snap.UFW_FILES`, `canary_egress.FILES`, topology, kea_conf, fw_edit,
backups incl. every catalog item, api_server constants via `ast`). Writes are
temp + rename, so the target's *directory* must be covered; single-file
entries (`/etc/hosts` ...) do not count. Every `/etc`, `/usr`, `/boot` string
literal in includes/, plugins and the tripwire CLI must be covered,
`READ_ONLY` or a documented `KNOWN_GAPS` entry (no stale ones); new entries
are `-` optional; `systemd/` mirrors `pkg/`; drop-ins are conffiles; the
backup restore turns EROFS/EBUSY into a clear 409 "sandbox" refusal.
`--sandbox` (root): replays the snapshot restore + rollback, `ufw default`'s
in-place write, a backup restore and interface-assignment writes inside
`systemd-run` (`RootDirectory=` a scratch tree, `ProtectSystem=full`) with the
unit's own list (must fail exactly like the VM) and with the drop-ins (must
pass), and checks `/etc`, `/etc/rsyslog.d`, `/boot`, `/usr/bin` stay read-only.

## port_owner_check.py — port-ownership incidents (CI)

```bash
python3 tools/port_owner_check.py
```

Synthetic `ss -tlnp`/`ss -ulnp` and `systemctl list-sockets` output through
the listener attribution and the `portowner:*` / `sshd:wan` rules:
socket-activated sshd on LAN/VPN addresses (held by systemd, pid 1, until
the first connection) raises nothing; a socket on 0.0.0.0, `*` or the WAN
address, a real stranger, pid 1 without a matching socket unit and a
socket-activated stranger service all still alert.

## Installer firewall defaults (in firewall_safety_check.py)

`t_installer_defaults` cuts `step_firewall` out of `tuxwall-install.sh`, runs
it with bash against a fake `ufw` (its two file edits redirected to a temp
dir), loads the recorded rules plus the postinst's LAN mDNS rule into a
ruleset and runs the Findings lint on it: a fresh gateway install has no
medium/high/critical finding, SSH and the dashboard work from the LAN and are
closed on the WAN, 51820/udp stays closed until WireGuard is set up (then
tagged `tuxwall-wireguard`, WAN only, plus SSH/DNS from the VPN subnets via
`api_server.wg_ufw_open_rules`). A session over the WAN gets the same
LAN-only rules; `--ssh-wan` adds a rate-limited WAN rule that Findings
flags; the old defaults reproduce the VM's 2 high + 2 medium findings.

## agent_commands_check.py — the AI assistant's commands (CI)

```bash
python3 tools/agent_commands_check.py [--context /srv/tuxwall-org/agent/tuxwall.json] [--system]
```

`pkg/usr/local/lib/tuxwall/agent_commands.py` is the one list of what the
assistant may run with sudo. The check makes sure the shipped opencode.json
rules and the AGENTS.md section are exactly what it generates, the sudoers
file passes visudo (when available) without wildcards and names only known
commands, and every `sudo ...` in AGENTS.md and the agent skills is an
allowed line (exact match; commands the owner runs are marked "owner runs"
or sit in an `<!-- owner-only -->` block). `tuxwall-diag`: injection
attempts are refused (also as a real process), the redactor hides fake
secrets of every kind, NAT "missing" leads to the repair line. The postinst
helpers rewrite the sudoers file, AGENTS.md and the global opencode.json
permission block only where TuxWall wrote them (fake visudo, rollback).
`--context` also checks the commands an agent runs from the published
context document; `--system` (on a router) requires every command path to
exist.
