#!/usr/bin/env bash
set -euo pipefail
APPDIR="$(realpath "${1:?usage: samba-module-clean-test.sh AppDir smb-uri}")"
URI="${2:?usage: samba-module-clean-test.sh AppDir smb-uri}"
HERE="$(cd "$(dirname "$0")" && pwd)"
BUILDER="${BROSSH_BUILD_IMAGE:-brossh-appimage-builder:ubuntu24.04}"
RUNTIME="${BROSSH_RUNTIME_IMAGE:-ubuntu:24.04}"
MODULE="$(find "$APPDIR/usr/lib/brossh-samba/gensec" -maxdepth 1 -type f -name '*.so' -printf '%f\n' | head -1)"
[ -n "$MODULE" ] || { echo 'No packaged gensec module' >&2; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$HERE:/src:ro" -v "$WORK:/out" "$BUILDER" sh -ec '
        cc $(pkg-config --cflags smbclient) /src/samba-module-probe.c -o /out/probe $(pkg-config --libs smbclient) -ldl
        patchelf --set-rpath '\''$ORIGIN/../lib'\'' /out/probe
    '
docker run --rm --read-only --network host --tmpfs /tmp \
    -v "$APPDIR/usr/lib:/bundle/lib:ro" -v "$WORK/probe:/bundle/bin/probe:ro" \
    -e HOME=/tmp -e BROSSH_SMB_PROBE_USER -e BROSSH_SMB_PROBE_PASSWORD -e BROSSH_SMB_PROBE_WORKGROUP \
    "$RUNTIME" sh -ec '
        if ldconfig -p | grep -q libsmbclient; then echo "Runtime contains system libsmbclient" >&2; exit 1; fi
        exec /bundle/bin/probe /bundle/lib/brossh-samba "/bundle/lib/brossh-samba/gensec/$1" "$2"
    ' sh "$MODULE" "$URI"
