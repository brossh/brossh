#!/usr/bin/env bash

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
APP="$WORK/AppDir"
ID=io.github.brossh.BroSSH
mkdir -p "$APP/usr/bin" "$APP/usr/share/applications" "$APP/usr/share/icons/hicolor/256x256/apps"
cp "$HERE/AppRun" "$APP/AppRun"
cp "$HERE/$ID.desktop" "$APP/usr/share/applications/"
cp "$HERE/$ID.png" "$APP/usr/share/icons/hicolor/256x256/apps/"
for bin in brossh brossh-gui brossh-mcp brossh-ctrl; do
cat > "$APP/usr/bin/$bin" <<'BIN'
#!/bin/sh
if [ "${ARGV0+x}" ]; then echo 'ARGV0 leaked to executable' >&2; exit 1; fi
printf '%s\n' "${0##*/}" "$@"
BIN
  chmod +x "$APP/usr/bin/$bin"
done
export XDG_CONFIG_HOME="$WORK/config" XDG_DATA_HOME="$WORK/data" APPIMAGE="$WORK/suite image.AppImage"
export DOCUMENT_LAUNCH_LOG="$WORK/document-launch"
cat > "$APPIMAGE" <<'IMAGE'
#!/bin/sh
printf '%s\n' "$@" > "$DOCUMENT_LAUNCH_LOG"
IMAGE
chmod +x "$APPIMAGE"
mkdir -p "$APP/usr/share/mime/packages" "$APP/usr/share/brossh"
cp "$HERE/$ID.xml" "$APP/usr/share/mime/packages/"
unset ARGV0
[ "$("$APP/AppRun")" = brossh-gui ]
for pair in 'gui brossh-gui' 'cli brossh' 'ctrl brossh-ctrl' 'mcp brossh-mcp'; do
  read -r route binary <<< "$pair"
  [ "$("$APP/AppRun" "$route" 'argument with spaces')" = "$(printf '%s\n%s' "$binary" 'argument with spaces')" ]
done
for binary in brossh brossh-gui brossh-mcp brossh-ctrl; do
  [ "$(ARGV0="/some/path/$binary" "$APP/AppRun" --help)" = "$(printf '%s\n%s' "$binary" --help)" ]
done
[ ! -d "$XDG_DATA_HOME" ]
[ "$("$APP/AppRun" --integrate)" = "$(printf '%s\n%s' brossh-gui --integrate)" ]
[ "$(XDG_DATA_HOME=/dev/null "$APP/AppRun" cli)" = brossh ]
echo 'AppRun dispatch and argument preservation tests passed'
