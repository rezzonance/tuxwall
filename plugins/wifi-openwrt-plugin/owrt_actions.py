"""Remote scripts for per-AP management actions.

Every value interpolated into a script is validated first (owrt_stats.valid_*:
strict MAC / radio / LED name patterns, clamped integers) AND shell-quoted, so
nothing from a request can change the command structure. Each script logs an
audit line on the AP itself (`logger -t tuxwall`) and prints @@APPLIED on
success or "@@ERR <reason>" otherwise. Long-running or connection-breaking
steps (reboot, radio restart, LED restore) are detached so the SSH session
returns first.
"""
import owrt_stats as st

q = st.shell_quote


def detach(body, *args):
    """Background `sh -c body _ args...` that outlives the SSH session.

    OpenWrt's busybox has no `nohup` (25.12 default config), so SIGHUP is
    ignored in a subshell instead - an ignored signal stays ignored across
    exec. `args` are shell words (already quoted / "$VAR" references)."""
    return "(trap '' HUP; exec sh -c %s _%s) >/dev/null 2>&1 </dev/null &" % (
        q(body), "".join(" " + a for a in args))


# A non-root SSH user cannot run any action (ubus ACLs, CAP_NET_ADMIN, LED
# sysfs) - and the detached steps would fail unseen - so say so up front.
NEED_ROOT = ("[ \"$(id -u)\" = 0 ] || { echo '@@ERR management actions need the root user on the access point "
             "(the SSH username in the plugin settings)'; exit 0; }")


def reboot_script():
    return "\n".join([
        NEED_ROOT,
        "logger -t tuxwall 'reboot requested from the TuxWall dashboard'",
        detach("sleep 2; reboot"),
        "echo @@APPLIED",
        "",
    ])


def kick_script(mac, ban_seconds=0):
    mac = st.valid_mac(mac)
    ban_ms = st.clamp_int(ban_seconds, 0, 3600, 0) * 1000
    req = '{"addr":"%s","reason":5,"deauth":true,"ban_time":%d}' % (mac, ban_ms)
    return "\n".join([
        NEED_ROOT,
        "M=%s" % q(mac),
        "logger -t tuxwall %s" % q("disconnect client %s (ban %d s) requested from the TuxWall dashboard"
                                     % (mac, ban_ms // 1000)),
        "ok=0",
        "for o in $(ubus list 'hostapd.*' 2>/dev/null); do",
        # del_client answers success for any address - only call it where the client is
        "  ubus call \"$o\" get_clients 2>/dev/null | grep -qi \"\\\"$M\\\"\" || continue",
        "  ubus call \"$o\" del_client %s >/dev/null 2>&1 && ok=1" % q(req),
        "done",
        "if [ \"$ok\" = 0 ] && command -v iw >/dev/null 2>&1; then",
        "  for d in /sys/class/net/*; do",
        "    n=${d##*/}",
        "    [ -d \"$d/phy80211\" ] || continue",
        "    iw dev \"$n\" station get \"$M\" >/dev/null 2>&1 && iw dev \"$n\" station del \"$M\" && ok=1",
        "  done",
        "fi",
        "[ \"$ok\" = 1 ] && echo @@APPLIED || echo '@@ERR client is not associated with this access point'",
        "",
    ])


def radio_restart_script(radio):
    radio = st.valid_radio(radio)
    return "\n".join([
        NEED_ROOT,
        "R=%s" % q(radio),
        "[ \"$(uci -q get wireless.\"$R\")\" = wifi-device ] || { echo '@@ERR no such radio on this access point'; exit 0; }",
        "logger -t tuxwall %s" % q("restart of radio %s requested from the TuxWall dashboard" % radio),
        detach('wifi down "$1"; sleep 2; wifi up "$1"', '"$R"'),
        "echo @@APPLIED",
        "",
    ])


# $1 seconds, $2 LED dir, $3 previous trigger, $4 brightness, $5-$8 netdev
# settings, $9 lock file
RESTORE = ('sleep "$1"; echo "$3" > "$2/trigger"; '
           'if [ "$3" = netdev ]; then '
           '[ -n "$5" ] && echo "$5" > "$2/device_name"; '
           '[ -n "$6" ] && echo "$6" > "$2/link"; '
           '[ -n "$7" ] && echo "$7" > "$2/rx"; '
           '[ -n "$8" ] && echo "$8" > "$2/tx"; fi; '
           '[ "$3" = none ] && echo "$4" > "$2/brightness"; '
           'rm -f "$9"; '
           'logger -t tuxwall "locate: LED restored to $3"')


def locate_script(led, seconds=30):
    led = st.valid_led(led)
    secs = st.clamp_int(seconds, 5, 300, 30)
    return "\n".join([
        NEED_ROOT,
        "L=/sys/class/leds/%s" % q(led),
        "[ -w \"$L/trigger\" ] || { echo '@@ERR LED not found or not writable'; exit 0; }",
        "grep -qw timer \"$L/trigger\" || { echo '@@ERR this LED cannot blink (no timer trigger; install kmod-ledtrig-timer)'; exit 0; }",
        # a second locate while one runs would save "timer" as the trigger to restore
        "K=/tmp/tuxwall-locate.%s" % q(led),
        "[ -e \"$K\" ] && { echo '@@ERR this LED is already blinking - try again when it stops'; exit 0; }",
        ": > \"$K\"",
        "prev=$(sed -n 's/.*\\[\\([^]]*\\)\\].*/\\1/p' \"$L/trigger\")",
        "[ -n \"$prev\" ] || prev=none",
        "bri=$(cat \"$L/brightness\" 2>/dev/null || echo 0)",
        "dev=''; lnk=''; rxx=''; txx=''",
        "if [ \"$prev\" = netdev ]; then",
        "  dev=$(cat \"$L/device_name\" 2>/dev/null); lnk=$(cat \"$L/link\" 2>/dev/null)",
        "  rxx=$(cat \"$L/rx\" 2>/dev/null); txx=$(cat \"$L/tx\" 2>/dev/null)",
        "fi",
        "logger -t tuxwall %s" % q("locate: blinking LED %s for %d s (requested from the TuxWall dashboard)"
                                     % (led, secs)),
        "echo timer > \"$L/trigger\"",
        "echo 150 > \"$L/delay_on\" 2>/dev/null",
        "echo 150 > \"$L/delay_off\" 2>/dev/null",
        detach(RESTORE, str(secs), '"$L"', '"$prev"', '"$bri"', '"$dev"', '"$lnk"', '"$rxx"', '"$txx"', '"$K"'),
        "echo @@APPLIED",
        "",
    ])
