#!/usr/bin/env bash
# TuxWall — install official Ookla Speedtest CLI without snap or apt repo.
#
# Optional: the Traffic Shaping speed + bufferbloat test is built in (it uses
# Cloudflare's speed test service and needs no extra package). Ookla's CLI is
# a second engine for admins who want it. It is proprietary, NOT part of
# TuxWall, and comes under Ookla's own licence
# (https://www.speedtest.net/about/eula) - this script only fetches it from
# Ookla onto this machine.
#
# Why not the apt repo or vendoring?
#   - Ookla's packagecloud repo has no builds past jammy; on noble/resolute
#     and later `script.deb.sh` writes a codename with no Packages file, so
#     `apt install speedtest` 404s (Ookla's own workaround is to pin "jammy").
#   - The `speedtest` snap is an unofficial third-party wrapper (Proprietary,
#     publisher: Yuzukosho), pulls in snapd, and is best avoided on a gateway.
#   - The binary itself is proprietary — committing it to git or the .deb
#     would redistribute it and break the `Architecture: all` package.
#
# This script downloads the official static tarball from Ookla at install
# time (the user fetches from Ookla, we don't redistribute), picks the
# right architecture, and installs to /usr/local/bin/speedtest.
#
# Usage:
#   sudo bash scripts/install-speedtest.sh [--accept-ookla-license] [--check] [--version=1.2.0] [--force]
#   --accept-ookla-license  you have read and accept Ookla's licence (EULA)
#             and privacy policy (links below); without it the script asks
#             on a terminal and downloads nothing when there is none
#   --check   exit 0 if a working `speedtest` is already on PATH, 1 otherwise
#   --force   re-download even if a working binary exists
#
# Neither the TuxWall package nor the installer runs this on its own (the
# installer only with --with-ookla). Before the first Ookla test the
# dashboard also asks an administrator to accept Ookla's terms once.
set -euo pipefail

VERSION="1.2.0"
FORCE=0
CHECK_ONLY=0
ACCEPT=0
EULA_URL="https://www.speedtest.net/about/eula"
PRIVACY_URL="https://www.speedtest.net/about/privacy"
for arg in "$@"; do
  case "$arg" in
    --version=*) VERSION="${arg#--version=}" ;;
    --force) FORCE=1 ;;
    --check) CHECK_ONLY=1 ;;
    --accept-ookla-license) ACCEPT=1 ;;
    *) echo "Unknown arg: $arg (see header)" >&2; exit 2 ;;
  esac
done
[[ $VERSION =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] || { echo "Bad --version: $VERSION" >&2; exit 2; }

have_speedtest() {
  command -v speedtest >/dev/null 2>&1 && speedtest --version >/dev/null 2>&1
}

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  have_speedtest && exit 0 || exit 1
fi

if [[ "$FORCE" -eq 0 ]] && have_speedtest; then
  echo "speedtest already installed: $(command -v speedtest) ($(speedtest --version 2>/dev/null | head -n1))"
  exit 0
fi

echo "Ookla's speedtest CLI is not part of TuxWall: proprietary software under Ookla's own licence."
echo "  Licence (EULA):  $EULA_URL"
echo "  Privacy policy:  $PRIVACY_URL"
if [[ $ACCEPT -ne 1 ]]; then
  if [[ -t 0 ]]; then
    read -r -p "Do you accept Ookla's licence and privacy policy? Type yes to download: " ans || ans=""
    [[ ${ans,,} == yes ]] || { echo "Not accepted - nothing downloaded. The built-in speed test needs nothing."; exit 3; }
  else
    echo "Not downloaded: run it on a terminal, or add --accept-ookla-license once you have read and accept both." >&2
    exit 3
  fi
fi

# Map dpkg arch -> Ookla tarball arch suffix.
ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
case "$ARCH" in
  amd64|x86_64)   TARCH="x86_64" ;;
  arm64|aarch64)  TARCH="aarch64" ;;
  armhf)          TARCH="armhf" ;;
  armel)          TARCH="armel" ;;
  i386|i686)      TARCH="i386" ;;
  *) echo "Unsupported architecture for Ookla speedtest: $ARCH" >&2; exit 1 ;;
esac

URL="https://install.speedtest.net/app/cli/ookla-speedtest-${VERSION}-linux-${TARCH}.tgz"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Downloading official Ookla speedtest ${VERSION} (${TARCH})..."
if ! curl -fsSL --max-time 120 --retry 3 -o "$TMP/speedtest.tgz" "$URL"; then
  echo "Download failed: $URL" >&2
  echo "Fallbacks: sudo snap install speedtest, or Ookla's apt repo (https://www.speedtest.net/apps/cli)" >&2
  exit 1
fi

tar -xzf "$TMP/speedtest.tgz" -C "$TMP"
BIN="$TMP/speedtest"
[[ -x "$BIN" ]] || BIN="$TMP/ookla-speedtest-${VERSION}-linux-${TARCH}/speedtest"
[[ -x "$BIN" ]] || { echo "Tarball did not contain a speedtest binary" >&2; exit 1; }

install -m 0755 "$BIN" /usr/local/bin/speedtest
hash -r 2>/dev/null || true

if ! speedtest --version >/dev/null 2>&1; then
  echo "Installed but 'speedtest --version' failed" >&2
  exit 1
fi
echo "Installed: $(speedtest --version 2>/dev/null | head -n1) -> /usr/local/bin/speedtest"
