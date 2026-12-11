# Cloudflare Tunnel plugin for TuxWall

Status, security checks and alerts for **cloudflared** (Cloudflare Tunnel),
plus an opt-in way to install a new tunnel. It works next to a tunnel you
already run without touching it.

## What's new in 0.1.5

- **Help notes.** Overview, Security and Setup start with a one-line note on
  what the tab is for, with key points and an "Ask AI" button (TuxWall 3.5.3+;
  on older versions the Setup tab keeps its explanation paragraph).

## What's new in 0.1.4

- **Recent errors** shows only unexplained WRN/ERR lines from the journal,
  each with a plain-language summary and the line itself, with visitor URLs,
  hostnames and IPs removed. Known-harmless lines are counted in one muted
  line ("Notices: 3 visitor cancellations, 1 edge reconnect in 24 h
  (harmless)"); hover a notice to see what it means. These count as harmless:
  - visitor cancellations: `Incoming request ended abruptly: context canceled`
    and `stream … canceled by remote with error code 0`;
  - edge reconnects: a connection the edge closed with
    `Application error 0x0 (remote)`, or any terminated connection that is
    registered again within 5 minutes;
  - start-up DNS failures (`no such host`, `Failed to fetch features`,
    `Could not lookup srv records` and cloudflared's help lines) followed by
    a successful start within 60 s, e.g. at boot before the WAN had its
    DHCP lease;
  - service stops (connections closed after "Initiating graceful shutdown");
  - "No ingress rules" at start, followed by the remote configuration.
  Alerts mention only unexplained lines. Run the helper setup command again
  to update the helper; an older helper still works (the plugin classifies
  the few lines it sends).
- The **Tunnel** card shows the state like the other cards: "Connected" in
  green, "Degraded" amber, "Down" red, other states muted.

## What's new in 0.1.3 (re-review)

- File paths never come from a process's command line, only from the
  root-owned unit; from processes only flag names are read.
- Config and credential paths must be normalized absolute paths (no `..`);
  "inside /etc/cloudflared" is decided on the resolved path.
- A quick tunnel (`--url`) run by a non-root user outside systemd is a
  **warning** (it publishes a local service past the firewall).

## What's new in 0.1.2

- The **Adopt** and **Remove tunnel** buttons no longer show a loading spinner
  before they are clicked (TuxWall shows buttons whose label ends in "…" as
  busy). Both still open their preview / confirmation first.

## What's new in 0.1.1 (security review fixes)

- **Helper access**: only root and the plugin's own account (`twp-cloudflared`,
  TuxWall 3.5.3+) may connect (`SO_PEERCRED`); the key stays as a second factor
  and is rotated by every setup run. Non-ASCII keys no longer crash a request;
  a request must arrive within 5 s.
- **apt key**: the download must hold exactly Cloudflare's pinned key; the
  keyring apt trusts is `gpg --export` of that one key.
- **Detection**: only root-owned unit files (and drop-ins) count, and paths,
  config and metrics come from the unit, never from a process's arguments.
  Other processes named `cloudflared` are listed but not inspected. Config and
  credential files are read without following symlinks, never from a FIFO or
  device, at most 256 KiB, and outside `/etc/cloudflared` only when root-owned;
  YAML anchors/aliases are refused, fields length-capped. Metrics are read only
  from a listener owned by the tunnel process's uid.
- **New tunnels run sandboxed**: `DynamicUser=yes`, the token handed over by
  systemd (`LoadCredential`, the file stays root 0600), `ProtectSystem=strict`,
  no capabilities, `@system-service` system calls.
- Update rollback checks apt's result and the reconnect again (and keeps the
  old `.deb`); jobs have time and memory limits; an adoption is recorded only
  after its check; token files are never followed through symlinks; an
  `/etc/cloudflared` others can write is refused.
- State in the plugin's own home on TuxWall 3.5.3+ (survives restarts).

## What's in 0.1.0

- **Detection** of every cloudflared on the router: the apt package or a
  binary elsewhere, systemd units (also hand-made ones with another name),
  processes started outside systemd (e.g. a quick tunnel), and how each one
  authenticates: token file (`--token-file`), token in an EnvironmentFile,
  token on the command line or in the unit, config.yml + credentials file
  (locally managed) or quick tunnel. Several tunnels are listed separately.
- **Existing tunnel (managed outside the plugin)**: full status, read-only.
  The plugin never restarts, updates or edits it.
- **Adopt** (optional, with a preview): the plugin may then restart and
  update that tunnel and raise its alerts. How the tunnel authenticates and
  its ExecStart line stay as they are. A drop-in
  (`90-tuxwall-cloudflared.conf`, `Restart=on-failure`) is only added when
  the unit has no restart policy; no restart is needed for it. The unit
  files are backed up first (`/var/backups/tuxwall/cloudflared/adopt-<time>/`)
  and the adoption is undone automatically when the tunnel is not connected
  within the check time. **Release** undoes it at any time.
- **Install for new users** (Setup tab, explicit buttons only):
  1. Cloudflare's signed apt repository (`pkg.cloudflare.com`, keyring in
     `/usr/share/keyrings/cloudflare-public-v2.gpg`, its fingerprint checked
     against the one built into the plugin) and the `cloudflared` package;
  2. paste the tunnel token from the Zero Trust dashboard. It is stored
     root-only (0600) in `/etc/cloudflared/token`, handed to the service by
     systemd (`LoadCredential`) and read with `--token-file` (through the
     environment on cloudflared versions without that flag) - never on a
     command line, never shown again;
  3. `cloudflared.service` is written (metrics on `127.0.0.1:20241`-`20245`),
     enabled and started, and the plugin waits for an edge connection. A
     token Cloudflare rejects fails cleanly: the service is stopped and
     disabled, and the page says why ("Cloudflare rejected the token ...").
  - **Remove**: stop and disable, delete the unit, keep or delete the
    token, optionally remove the package.
  - Locally-managed tunnels (config.yml ingress rules) are shown read-only.
- **Status**: service state, edge connections and locations (cloudflared's
  metrics endpoint on loopback: the `--metrics` address, else the default
  ports 20241-20245; no unit is changed to add one), version against the
  apt candidate, uptime, reconnects over 24 h (metrics samples, or the
  journal through the helper).
- **Alerts** (System → Alerts → Alert types):
  - *Cloudflare tunnel down* - no edge connection or the service not
    running for 2 minutes; push by default;
  - *Cloudflare tunnel degraded* - fewer than the usual 4 connections for
    more than 10 minutes; dashboard only;
  - *cloudflared update available* - dashboard only, at most once a week.

  Down/degraded cover tunnels the plugin created or adopted; the setting
  *Also alert for a tunnel managed outside the plugin* extends them to an
  existing tunnel without adopting it.
- **Security checks**: cloudflared is outbound-only (no open ports);
  token on a command line or in a unit file; world- or group-readable token
  and credentials files; **stray token backups** next to the token (flagged,
  never deleted by the plugin); a metrics endpoint on all addresses; the
  TuxWall dashboard or SSH published through a locally-managed tunnel
  without Cloudflare Access; for remotely-managed tunnels a note to protect
  such hostnames with an Access application.

## The privileged helper

The dashboard API runs with `NoNewPrivileges=yes`, so a plugin cannot use
sudo. Reading the status needs no privileges at all. Everything that
changes the system goes through a small root helper you install once:

```bash
sudo sh /etc/tuxwall/plugins/cloudflared/helper/setup-helper.sh            # install / update
sudo sh /etc/tuxwall/plugins/cloudflared/helper/setup-helper.sh --remove   # remove
```

The helper needs **TuxWall 3.5.3+**: the plugin worker then runs as its own
account `twp-cloudflared`, and only that account and root may connect.

It installs `/usr/local/sbin/tuxwall-cloudflared-helper` (only when the
plugin's files match their integrity pin, all root-owned),
`tuxwall-cloudflared-helper.socket` (+ `@.service`, one root process per
request, `/run/tuxwall-cloudflared-helper.sock`, `root:twp-cloudflared` 0660)
and a new random key on every run (`/etc/tuxwall/cloudflared-helper.key` and
the plugin's root-only `config.json`, which the dashboard hands only to the
plugin's own worker). The helper checks the peer (`SO_PEERCRED`: root or
`twp-cloudflared`) before reading anything, then the key. Long actions run as
`tuxwall-cloudflared-job-*` units (`systemd-run`, at most 30 min and 512 MB);
their progress is in `/run/tuxwall-cloudflared/jobs/` (no secrets; root and
the plugin's group only). `--remove` also stops running jobs and deletes the
key from the config.

**AI assistant**: `sudo tuxwall-diag cloudflared` (TuxWall 3.5.3+) shows the
helper's read-only status, or "helper not installed". The setup no longer
adds a sudoers line of its own (it removes the one 0.1.0 added). The
assistant cannot install, adopt, change tokens or restart.

Re-run the setup after reinstalling the plugin (uninstalling a plugin
deletes its config and its account).

## Settings

| Setting | Default | |
|---|---|---|
| Usual edge connections | `4` | 1-16; fewer for 10 minutes = degraded |
| Connection check after a change (seconds) | `45` | 15-300 |
| Also alert for a tunnel managed outside the plugin | off | |
| Helper key | set by the setup | secret |

## Files

| Path | Written by | |
|---|---|---|
| `/etc/cloudflared/token` | helper (install) | root 0600, handed to the dynamic-user service by `LoadCredential` |
| `/etc/systemd/system/cloudflared.service` | helper (install) | carries the line `# tuxwall-cloudflared-plugin: managed` |
| `/etc/systemd/system/<unit>.d/90-tuxwall-cloudflared.conf` | helper (adopt, only when needed) | |
| `/etc/tuxwall/cloudflared/adopted.json` | helper (adopt) | unit names + checksums, no secrets |
| `/var/backups/tuxwall/cloudflared/` | helper (adopt) | unit backups, 0700 |
| `/var/lib/tuxwall/plugin-home/cloudflared/state/` | plugin worker (`twp-cloudflared`) | metrics samples and alert clocks (TuxWall 3.5.3+; older: tuxwall.service's private /var/tmp) |

## Tests

```bash
python3 plugins/cloudflared-plugin/tests/test_cloudflared.py
```

A fake host (temp root; systemctl, apt, dpkg, journalctl, ss, gpg and the
metrics endpoint answered from memory): detection of each setup style,
token secrecy (API answers, job files, command lines, logs), install, the
fake-token failure, adopt with auto-revert, alerts with debounce, update
rollback, uninstall.
