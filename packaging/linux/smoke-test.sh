#!/usr/bin/env bash

set -euo pipefail
ARTIFACT="$(readlink -f "${1:?usage: smoke-test.sh path/to/suite.AppImage}")"
WORK="$(mktemp -d)"
GUI_PID= XVFB_PID=
cleanup() {
  [ -z "$GUI_PID" ] || kill "$GUI_PID" 2>/dev/null || true
  [ -z "$XVFB_PID" ] || kill "$XVFB_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
export HOME="$WORK/home" XDG_DATA_HOME="$WORK/data" XDG_CONFIG_HOME="$WORK/config" XDG_RUNTIME_DIR="$WORK/runtime"
mkdir -p "$HOME" "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
export APPIMAGE_EXTRACT_AND_RUN=1
unset WAYLAND_DISPLAY ARGV0 APPIMAGE APPDIR
export WINIT_UNIX_BACKEND=x11 LIBGL_ALWAYS_SOFTWARE=1
Xvfb -displayfd 3 -screen 0 1440x1000x24 -nolisten tcp 3>"$WORK/display" >"$WORK/xvfb.log" 2>&1 &
XVFB_PID=$!
for _ in {1..100}; do
  [ ! -s "$WORK/display" ] || break
  sleep 0.1
done
export DISPLAY=":$(cat "$WORK/display")"
timeout 30 "$ARTIFACT" cli --help
timeout 30 "$ARTIFACT" mcp --help
timeout 30 "$ARTIFACT" ctrl --help
for binary in brossh brossh-gui brossh-mcp brossh-ctrl; do
  ln -s "$ARTIFACT" "$WORK/$binary"
  timeout 30 "$WORK/$binary" --help >"$WORK/$binary.help"
  grep -qi usage "$WORK/$binary.help"
done
"$ARTIFACT" >"$WORK/gui.log" 2>&1 &
GUI_PID=$!
window_found=0
for _ in {1..300}; do
  if ! kill -0 "$GUI_PID" 2>/dev/null; then cat "$WORK/gui.log"; exit 1; fi
  if xwininfo -root -tree >"$WORK/windows" 2>/dev/null && grep -qi '"brossh' "$WORK/windows"; then
    window_found=1
    break
  fi
  sleep 0.1
done
[ "$window_found" = 1 ] || { cat "$WORK/gui.log"; echo 'GUI window did not appear' >&2; exit 1; }
cat "$WORK/windows"
ID=io.github.brossh.BroSSH


for _ in {1..100}; do
  if [ -s "$XDG_DATA_HOME/applications/$ID.desktop" ] && [ -s "$XDG_DATA_HOME/icons/hicolor/256x256/apps/$ID.png" ]; then
    break
  fi
  sleep 0.1
done
test -s "$XDG_DATA_HOME/applications/$ID.desktop"
test -s "$XDG_DATA_HOME/icons/hicolor/256x256/apps/$ID.png"
timeout 30 "$ARTIFACT" ctrl openControlPanel
if [ -n "${SMOKE_SCREENSHOT:-}" ]; then
  sleep 1
  import -window root "$SMOKE_SCREENSHOT"
fi

if timeout 30 "$ARTIFACT" ctrl newTerminal packaging-smoke >"$WORK/ctrl.log" 2>&1; then
  echo 'unexpected newTerminal success on a locked fresh vault' >&2; exit 1
fi
cat "$WORK/ctrl.log"
grep -q 'vault is locked' "$WORK/ctrl.log"
timeout 30 "$ARTIFACT" ctrl exit
for _ in {1..100}; do
  kill -0 "$GUI_PID" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$GUI_PID" 2>/dev/null; then echo 'GUI did not exit' >&2; exit 1; fi
wait "$GUI_PID"
GUI_PID=
echo 'AppImage GUI, CLI, MCP, control and argv[0] smoke checks passed (extract-and-run)'
