#!/bin/sh
# Install (or remove) the root helper of the TuxWall Cloudflare Tunnel plugin.
#
#   sudo sh /etc/tuxwall/plugins/cloudflared/helper/setup-helper.sh           install / update
#   sudo sh /etc/tuxwall/plugins/cloudflared/helper/setup-helper.sh --remove  remove it again
#
# Installs:
#   /usr/local/sbin/tuxwall-cloudflared-helper           (root 0755, from this folder)
#   /etc/systemd/system/tuxwall-cloudflared-helper.socket (+ @.service)
#   /etc/tuxwall/cloudflared-helper.key                   (root 0600, random)
#   helper_key in /etc/tuxwall/plugins/cloudflared/config.json (root 0600)
#   /etc/sudoers.d/tuxwall-cloudflared                    (only when the AI assistant
#     user tuxwall-agent exists: it may run "tuxwall-cloudflared-helper status", nothing else)
# Nothing here touches cloudflared or a tunnel.
set -eu
umask 077
[ "$(id -u)" = 0 ] || { echo "run as root (sudo sh $0)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
PLUGIN_DIR=$(dirname "$HERE")
HELPER=/usr/local/sbin/tuxwall-cloudflared-helper
UNITS=/etc/systemd/system
KEY=/etc/tuxwall/cloudflared-helper.key
SUDOERS=/etc/sudoers.d/tuxwall-cloudflared
CONFIG=$PLUGIN_DIR/config.json

if [ "${1:-}" = "--remove" ]; then
  systemctl disable --now tuxwall-cloudflared-helper.socket 2>/dev/null || true
  rm -f "$UNITS/tuxwall-cloudflared-helper.socket" "$UNITS/tuxwall-cloudflared-helper@.service" "$HELPER" "$SUDOERS" "$KEY"
  systemctl daemon-reload
  echo "helper removed (tunnels, cloudflared and the adoption record are unchanged)"
  exit 0
fi

[ "$(stat -c %u "$PLUGIN_DIR")" = 0 ] || { echo "$PLUGIN_DIR is not owned by root - refusing" >&2; exit 1; }
if id tuxwall-plugin >/dev/null 2>&1; then GROUP=$(id -gn tuxwall-plugin); else GROUP=nogroup; fi
getent group "$GROUP" >/dev/null || GROUP=root

install -m 0755 -o root -g root "$HERE/tuxwall_cloudflared_helper.py" "$HELPER"
sed "s/@GROUP@/$GROUP/" "$HERE/tuxwall-cloudflared-helper.socket" > "$UNITS/tuxwall-cloudflared-helper.socket"
install -m 0644 -o root -g root "$HERE/tuxwall-cloudflared-helper@.service" "$UNITS/tuxwall-cloudflared-helper@.service"
chmod 0644 "$UNITS/tuxwall-cloudflared-helper.socket"

mkdir -p /etc/tuxwall
if [ ! -s "$KEY" ]; then
  python3 -c 'import secrets; print(secrets.token_hex(32))' > "$KEY"
fi
chown root:root "$KEY"; chmod 0600 "$KEY"
python3 - "$CONFIG" "$KEY" <<'PY'
import json, os, sys, tempfile
cfg_path, key_path = sys.argv[1], sys.argv[2]
key = open(key_path).read().strip()
try:
    cfg = json.load(open(cfg_path))
    if not isinstance(cfg, dict):
        cfg = {}
except (OSError, ValueError):
    cfg = {}
cfg["helper_key"] = key
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(cfg_path), prefix=".config.json.", suffix=".tmp")
os.fchmod(fd, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(cfg, f, indent=2)
os.replace(tmp, cfg_path)
PY

if id tuxwall-agent >/dev/null 2>&1 && [ -d /etc/sudoers.d ]; then
  tmp=$(mktemp /etc/sudoers.d/.tuxwall-cloudflared.XXXXXX)
  {
    echo "# TuxWall Cloudflare Tunnel plugin (setup-helper.sh): the AI assistant may READ the tunnel"
    echo "# status (no secrets). Install, adopt, token changes and restarts stay with the owner."
    echo "tuxwall-agent ALL=(root) NOPASSWD: $HELPER status"
  } > "$tmp"
  chmod 0440 "$tmp"
  if visudo -cf "$tmp" >/dev/null; then mv -f "$tmp" "$SUDOERS"; else rm -f "$tmp"; echo "sudoers line rejected by visudo - skipped" >&2; fi
fi

systemctl daemon-reload
systemctl enable --now tuxwall-cloudflared-helper.socket >/dev/null
echo "helper $($HELPER version) installed; socket group $GROUP; key in $KEY and the plugin config"
