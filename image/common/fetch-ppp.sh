#!/bin/bash
# Fetch the pinned PPPoE client packages (image/common/ppp-bundle.list) into
# the first-boot payload: https only, each file checked against its pinned
# SHA-256 and size. Cached between builds.
#
#   fetch-ppp.sh CACHE_DIR PAYLOAD_DIR
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIST="${TUXWALL_PPP_LIST:-$HERE/ppp-bundle.list}"
ARCHIVE="${TUXWALL_PPP_ARCHIVE:-https://archive.ubuntu.com/ubuntu}"
LAUNCHPAD="${TUXWALL_PPP_LAUNCHPAD:-https://launchpad.net/ubuntu/+archive/primary/+files}"
die() { echo "fetch-ppp.sh: $*" >&2; exit 1; }
[[ $# -eq 2 ]] || die "usage: fetch-ppp.sh CACHE_DIR PAYLOAD_DIR"
cache=$1 payload=$2
mkdir -p "$cache" "$payload"
fetch() { curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 -o "$2" "$1"; }
good() { [[ -f $1 ]] && [[ "$(stat -c %s "$1")" == "$3" ]] && [[ "$(sha256sum "$1" | cut -d' ' -f1)" == "$2" ]]; }
n=0
while IFS='|' read -r file pool sha size; do
    [[ -z $file || $file == \#* ]] && continue
    [[ $file =~ ^[A-Za-z0-9.+_~-]+\.deb$ && $pool =~ ^pool/[a-z0-9/.+-]+$ && $sha =~ ^[0-9a-f]{64}$ && $size =~ ^[0-9]+$ ]] \
        || die "bad line in $LIST: $file"
    c="$cache/$file"
    if ! good "$c" "$sha" "$size"; then
        rm -f "$c" "$c.part"
        fetch "$ARCHIVE/$pool/$file" "$c.part" 2>/dev/null || fetch "$LAUNCHPAD/$file" "$c.part" \
            || die "cannot download $file"
        good "$c.part" "$sha" "$size" || { rm -f "$c.part"; die "$file: SHA-256 or size differs from the pin"; }
        mv "$c.part" "$c"
    fi
    install -m 0644 "$c" "$payload/$file"
    echo "ppp bundle: $file ok"
    n=$((n + 1))
done <"$LIST"
(( n > 0 )) || die "no packages in $LIST"
