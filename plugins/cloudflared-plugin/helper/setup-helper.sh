#!/bin/sh
# Install, update or remove the root helper of the TuxWall Cloudflare Tunnel plugin.
#
#   sudo sh /etc/tuxwall/plugins/cloudflared/helper/setup-helper.sh           install / update (new key)
#   sudo sh /etc/tuxwall/plugins/cloudflared/helper/setup-helper.sh --rotate  the same (every run rotates the key)
#   sudo sh /etc/tuxwall/plugins/cloudflared/helper/setup-helper.sh --remove  remove it again
#
# Needs TuxWall 3.5.3+: the plugin worker runs as its own account twp-cloudflared,
# and only that account (and root) may connect to the helper (SO_PEERCRED).
# Installs:
#   /usr/local/sbin/tuxwall-cloudflared-helper            (root 0755, from this folder,
#                                                          only when it matches the plugin's pin)
#   /etc/systemd/system/tuxwall-cloudflared-helper.socket (root:twp-cloudflared 0660) + @.service
#   /etc/tuxwall/cloudflared-helper.key                   (root 0600, new random key on every run)
#   helper_key in /etc/tuxwall/plugins/cloudflared/config.json (root 0600; the dashboard hands it
#                                                          to the plugin's own worker on stdin)
# No sudoers line: the AI assistant reads the status with `sudo tuxwall-diag cloudflared`.
# Nothing here touches cloudflared or a tunnel.
set -eu
umask 077
[ "$(id -u)" = 0 ] || { echo "run as root (sudo sh $0)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd -P)
PLUGIN_DIR=$(dirname "$HERE")
HELPER=/usr/local/sbin/tuxwall-cloudflared-helper
UNITS=/etc/systemd/system
KEY=/etc/tuxwall/cloudflared-helper.key
OLD_SUDOERS=/etc/sudoers.d/tuxwall-cloudflared
CONFIG=$PLUGIN_DIR/config.json
INCLUDES=/var/www/html/includes
ACCOUNT=twp-cloudflared

set_key_in_config() {   # set_key_in_config KEYFILE|"" -> helper_key set (or removed), atomically, 0600
  [ -f "$CONFIG" ] || [ -n "$1" ] || return 0
  python3 -I - "$CONFIG" "$1" <<'PY'
import json, os, sys, tempfile
cfg_path, key_path = sys.argv[1], sys.argv[2]
try:
    cfg = json.load(open(cfg_path))
    cfg = cfg if isinstance(cfg, dict) else {}
except (OSError, ValueError):
    cfg = {}
if key_path:
    cfg["helper_key"] = open(key_path).read().strip()
else:
    cfg.pop("helper_key", None)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(cfg_path), prefix=".config.json.", suffix=".tmp")
os.fchmod(fd, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(cfg, f, indent=2)
os.replace(tmp, cfg_path)
PY
}

drop_old_sudoers() {    # the 0.1.0 line for the assistant: tuxwall-diag cloudflared replaces it
  if [ -f "$OLD_SUDOERS" ] && grep -q "setup-helper.sh" "$OLD_SUDOERS"; then
    rm -f "$OLD_SUDOERS"; echo "removed $OLD_SUDOERS (the assistant uses: sudo tuxwall-diag cloudflared)"
  fi
}

if [ "${1:-}" = "--remove" ]; then
  systemctl disable --now tuxwall-cloudflared-helper.socket 2>/dev/null || true
  systemctl stop 'tuxwall-cloudflared-job-*' 2>/dev/null || true
  rm -f "$UNITS/tuxwall-cloudflared-helper.socket" "$UNITS/tuxwall-cloudflared-helper@.service" "$HELPER" "$KEY"
  drop_old_sudoers
  set_key_in_config ""
  systemctl daemon-reload
  echo "helper removed, key deleted (tunnels, cloudflared and the adoption record are unchanged)"
  exit 0
fi
case "${1:-}" in ""|--rotate) ;; *) echo "usage: $0 [--rotate|--remove]" >&2; exit 2 ;; esac

# what becomes root code must be root's, unwritable by others, no symlink - and the pinned plugin content
for f in "$PLUGIN_DIR" "$HERE" "$HERE/tuxwall_cloudflared_helper.py" "$HERE/tuxwall-cloudflared-helper.socket" \
         "$HERE/tuxwall-cloudflared-helper@.service"; do
  [ ! -L "$f" ] || { echo "$f is a symlink - refusing" >&2; exit 1; }
  set -- $(stat -c '%u %a' "$f")
  [ "$1" = 0 ] || { echo "$f is not owned by root - refusing" >&2; exit 1; }
  case "$2" in *[2367]?|*[2367]) echo "$f is writable by group/others ($2) - refusing" >&2; exit 1 ;; esac
done
python3 -I - "$PLUGIN_DIR" "$INCLUDES/api_server.py" <<'PY' || { echo "the plugin's files do not match its integrity pin - refusing (reinstall or re-pin it on System > Plugins first)" >&2; exit 1; }
import ast, hashlib, json, os, sys
pdir, src = sys.argv[1], sys.argv[2]
pin = json.load(open(os.path.join(pdir, ".provenance.json")))
tree = ast.parse(open(src).read())
want = {"_plugin_hash_skip", "_plugin_content_hash", "PLUGIN_CONFIG_FILE", "PLUGIN_PIN_FILE", "PLUGIN_HASH_V"}
body = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name in want) or
        (isinstance(n, ast.Assign) and any(getattr(t, "id", "") in want for t in n.targets))]
g = {"os": os, "hashlib": hashlib}
exec(compile(ast.Module(body=body, type_ignores=[]), src, "exec"), g)
sys.exit(0 if g["_plugin_content_hash"](pdir, int(pin.get("hash_v", 2))) == pin.get("content_sha256") else 1)
PY

GID=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import plugin_accounts as p; print(p.ensure("cloudflared")[1])' "$INCLUDES" 2>/dev/null) \
  || { echo "cannot create the plugin's own account $ACCOUNT (needs TuxWall 3.5.3+, includes/plugin_accounts.py) - refusing" >&2; exit 1; }
GROUP=$(getent group "$GID" | cut -d: -f1)
[ -n "$GROUP" ] && [ "$GROUP" != nogroup ] || { echo "no private group for $ACCOUNT - refusing" >&2; exit 1; }

install -m 0755 -o root -g root "$HERE/tuxwall_cloudflared_helper.py" "$HELPER"
sed "s/@GROUP@/$GROUP/" "$HERE/tuxwall-cloudflared-helper.socket" > "$UNITS/tuxwall-cloudflared-helper.socket"
chmod 0644 "$UNITS/tuxwall-cloudflared-helper.socket"
install -m 0644 -o root -g root "$HERE/tuxwall-cloudflared-helper@.service" "$UNITS/tuxwall-cloudflared-helper@.service"

mkdir -p /etc/tuxwall
tmpkey=$(mktemp /etc/tuxwall/.cloudflared-helper.key.XXXXXX)
python3 -I -c 'import secrets; print(secrets.token_hex(32))' > "$tmpkey"
chown root:root "$tmpkey"; chmod 0600 "$tmpkey"
mv -f "$tmpkey" "$KEY"
set_key_in_config "$KEY"
drop_old_sudoers

systemctl daemon-reload
systemctl enable tuxwall-cloudflared-helper.socket >/dev/null 2>&1
systemctl restart tuxwall-cloudflared-helper.socket
echo "helper $($HELPER version) installed; socket root:$GROUP 0660 (peers: root, $ACCOUNT); new key in $KEY and the plugin config"
