# Cloudflare Tunnel plugin for TuxWall

Status, security checks and alerts for **cloudflared** (Cloudflare Tunnel),
plus an opt-in way to install a new tunnel. It works next to a tunnel you
already run without touching it.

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
     root-only (0600) in `/etc/cloudflared/token` and read with
     `--token-file` (an EnvironmentFile on cloudflared versions without
     that flag) - never on a command line, never shown again;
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

It installs `/usr/local/sbin/tuxwall-cloudflared-helper`,
`tuxwall-cloudflared-helper.socket` (+ `@.service`, one root process per
request, `/run/tuxwall-cloudflared-helper.sock`, mode 0660 for the plugin
worker's group) and a random key in `/etc/tuxwall/cloudflared-helper.key`
and the plugin's root-only `config.json`. A request without that key is
refused, so other local users and other plugins cannot use the helper.
Long actions run as `tuxwall-cloudflared-job-*` units (`systemd-run`); their
progress is in `/run/tuxwall-cloudflared/jobs/` (no secrets).

**AI assistant**: when the `tuxwall-agent` user exists, the setup adds
`/etc/sudoers.d/tuxwall-cloudflared` with exactly one line (sudo-rs matches
arguments exactly):

```
tuxwall-agent ALL=(root) NOPASSWD: /usr/local/sbin/tuxwall-cloudflared-helper status
```

The assistant can read the status (as JSON, no secrets); it cannot install,
adopt, change tokens or restart. It has no helper key.

Re-run the setup after reinstalling the plugin (uninstalling a plugin
deletes its config, including the key).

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
| `/etc/cloudflared/token` | helper (install) | root 0600 |
| `/etc/systemd/system/cloudflared.service` | helper (install) | carries the line `# tuxwall-cloudflared-plugin: managed` |
| `/etc/systemd/system/<unit>.d/90-tuxwall-cloudflared.conf` | helper (adopt, only when needed) | |
| `/etc/tuxwall/cloudflared/adopted.json` | helper (adopt) | unit names + checksums, no secrets |
| `/var/backups/tuxwall/cloudflared/` | helper (adopt) | unit backups, 0700 |
| `/var/tmp/tuxwall-cloudflared/` | plugin worker | metrics samples and alert clocks (private to tuxwall.service) |

## Tests

```bash
python3 plugins/cloudflared-plugin/tests/test_cloudflared.py
```

A fake host (temp root; systemctl, apt, dpkg, journalctl, ss, gpg and the
metrics endpoint answered from memory): detection of each setup style,
token secrecy (API answers, job files, command lines, logs), install, the
fake-token failure, adopt with auto-revert, alerts with debounce, update
rollback, uninstall.
