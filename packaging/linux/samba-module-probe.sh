#!/usr/bin/env bash
set -euo pipefail
APPDIR="$(realpath "${1:?usage: samba-module-probe.sh AppDir smb-uri}")"
URI="${2:?usage: samba-module-probe.sh AppDir smb-uri}"
HERE="$(cd "$(dirname "$0")" && pwd)"
MODROOT="$APPDIR/usr/lib/brossh-samba"
MODULE="$(find "$MODROOT/gensec" -maxdepth 1 -type f -name '*.so' -print -quit)"
[ -n "$MODULE" ] || { echo "No packaged gensec module" >&2; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

read -r -a cflags <<< "$(pkg-config --cflags smbclient)"
read -r -a libs <<< "$(pkg-config --libs smbclient)"
cc "${cflags[@]}" "$HERE/samba-module-probe.c" -o "$WORK/brossh-samba-probe" "${libs[@]}" -ldl
patchelf --set-rpath "$APPDIR/usr/lib" "$WORK/brossh-samba-probe"
env -u LD_PRELOAD -u LD_LIBRARY_PATH "$WORK/brossh-samba-probe" "$MODROOT" "$MODULE" "$URI"
