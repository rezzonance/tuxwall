# tuxwall.org collector: health, alerts, backups

Operations notes for the community ban collector (`tuxwall-collector.service`,
`/opt/tuxwall-collector/tuxwall-collector.py`, DB
`/var/lib/tuxwall-collector/reports.db`). Trust model and publication rule:
[collector-trust-floor.md](collector-trust-floor.md).

## Health

`GET http://127.0.0.1:8009/health` (loopback only; nginx does not proxy it):

```json
{"service": "tuxwall-collector", "status": "ok", "db_ok": true,
 "last_ingest_age_s": 412, "stale_after_s": 21600,
 "list_size": 18615, "list_cap": 50000, "truncated": false}
```

- `status`:
  - `ok`;
  - `degraded`: no report accepted for more than 6 h, or the published list reached its cap;
  - `error` (HTTP 503): the database check (`PRAGMA quick_check`, cached for 10 min) failed.
- Aggregates only: no key material, no reporter data.
- `/healthz` (the published counters) is unchanged.

The unit restarts the service on any exit (`Restart=always`, 3 s).

## Alerts (router side)

On a router that runs the collector itself (it has
`/opt/tuxwall-collector/tuxwall-collector.py` or the unit file), the incident
monitor polls `/health`. It raises two alert types, listed under System > Alerts only on that
router:

| Type | Key | Default | When |
|---|---|---|---|
| Community ban collector is down | `collector:down` | Push + dashboard (critical) | no answer, or the DB check fails, 4 checks in a row (about 2 min; a restart takes about 3 s) |
| Community ban collector: no new reports | `collector:stale` | Dashboard only (warning) | it answers, but no report was accepted for more than 6 h |

Both resolve by themselves. Normal installs never list these types.

## Backups

`tuxwall-collector-backup.timer` runs daily at about 03:40.
`tuxwall-collector-backup.service` runs as `tuxwall-collector` and executes
`tuxwall-collector.py --backup /var/lib/tuxwall-collector-backup --keep 7`.
It:

- makes an online copy through SQLite's backup API. That is consistent while the
  collector writes; a plain `cp` of a WAL database is not.
- switches the copy to a rollback journal (a single self-contained file);
- removes the site-analytics salt from the copy, so a retained backup can't be
  used to recompute that day's visitor hashes (a restored copy starts a fresh
  daily salt);
- runs `PRAGMA integrity_check` on the copy;
- writes it 0600 as `reports-<UTC stamp>.db` into a 0700 directory owned by
  the service user;
- keeps the newest 7.

Check: `systemctl list-timers tuxwall-collector-backup.timer`,
`journalctl -u tuxwall-collector-backup`, `sudo ls -l /var/lib/tuxwall-collector-backup`.

On-demand copy: `sudo systemctl start tuxwall-collector-backup.service`.

### Restore

```
sudo systemctl stop tuxwall-collector
sudo cp -a /var/lib/tuxwall-collector/reports.db /var/lib/tuxwall-collector/reports.db.before-restore
sudo rm -f /var/lib/tuxwall-collector/reports.db-wal /var/lib/tuxwall-collector/reports.db-shm
sudo install -o tuxwall-collector -g tuxwall-collector -m 0600 \
    /var/lib/tuxwall-collector-backup/reports-<stamp>.db /var/lib/tuxwall-collector/reports.db
sudo systemctl start tuxwall-collector      # ExecStartPre re-owns the state dir
curl -s http://127.0.0.1:8009/health
```

Reports accepted since the copy are lost. Installs keep their own local bans, and new
catches arrive with the next reports.

## Deploy

`sudo bash scripts/deploy-collector.sh` installs the collector side only:

- the collector and the admin CLI;
- the service unit and the backup timer;
- the tuxwall.org nginx vhost and its limits.

It takes a consistent DB backup before the restart. Before 2026-12-08 the script also always overwrote the router
dashboard (`api_server.py`, `index.html`, scripts) and restarted
`tuxwall.service`. A collector deploy from an older checkout therefore downgraded
the router (audit F11). That now needs an explicit `--dashboard`.
