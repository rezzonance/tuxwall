Plugins for tools/route_inventory_check.py: the inventory points the plugin
host's PLUGINS_DIR here (read-only; every write is blocked by the sandbox) so
the plugin routes run on real data. `demo` is pinned correctly, `tampered`
changed after its pin (refused). File owners and modes are reported as
root/0644/0755 by the inventory whatever the checkout has. After editing a
file, re-pin: see pin() in tools/route_inventory_check.py (--pin-fixtures).
