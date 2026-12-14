#!/usr/bin/env bash


set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$ROOT/packaging/linux"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target/release-verification}"
mkdir -p "$CARGO_TARGET_DIR"
CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"
export CARGO_TARGET_DIR
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
case "${1:-}" in
  '') (cd "$ROOT" && cargo build --release --locked -p cli &&
       cargo rustc --release --locked -p gui --bin brossh-gui -- -C lto=off) ;;
  --skip-build) ;;
  *) echo "usage: $0 [--skip-build]" >&2; exit 2 ;;
esac
ARCH="$(uname -m)"
TOOL_VERSION=1.9.1
RUNTIME_VERSION=20251108
case "$ARCH" in
  x86_64)
    TOOL_SHA256=ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0
    RUNTIME_SHA256=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d ;;
  aarch64)
    TOOL_SHA256=f0837e7448a0c1e4e650a93bb3e85802546e60654ef287576f46c71c126a9158
    RUNTIME_SHA256=00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444 ;;
  *) echo "unsupported architecture: $ARCH" >&2; exit 2 ;;
esac
command -v zsyncmake >/dev/null || { echo 'zsyncmake is required (install zsync)' >&2; exit 1; }
VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
DIST="${DIST:-$ROOT/dist}"
mkdir -p "$DIST"
DIST="$(cd "$DIST" && pwd)"
BASE="brossh-$VERSION-linux-$ARCH"
WORK="$(mktemp -d "$CARGO_TARGET_DIR/package.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
APP_ID=io.github.brossh.BroSSH
APPDIR="$WORK/BroSSH.AppDir"
for bin in brossh-gui brossh; do
  install -Dm755 "$CARGO_TARGET_DIR/release/$bin" "$APPDIR/usr/bin/$bin"
done
bash "$HERE/bundle-libs.sh" "$APPDIR/usr/lib" "$APPDIR/usr/bin/brossh-gui" "$APPDIR/usr/bin/brossh"
if readelf -d "$APPDIR/usr/bin/brossh-gui" 2>/dev/null | grep -q 'libsmbclient\.so'; then
  bash "$HERE/bundle-samba-modules.sh" "$APPDIR"
fi
bash "$HERE/relocate-libs.sh" "$APPDIR"
ln -s brossh "$APPDIR/usr/bin/brossh-ctrl"
ln -s brossh "$APPDIR/usr/bin/brossh-mcp"
install -Dm644 "$HERE/$APP_ID.desktop" "$APPDIR/usr/share/applications/$APP_ID.desktop"
install -Dm644 "$HERE/$APP_ID.xml" "$APPDIR/usr/share/mime/packages/$APP_ID.xml"
install -Dm644 "$HERE/$APP_ID.png" "$APPDIR/usr/share/icons/hicolor/256x256/apps/$APP_ID.png"
rm -rf "${DIST:?}/$BASE"
mkdir -p "$DIST/$BASE"
cp -R "$APPDIR/usr/." "$DIST/$BASE/"
tar -C "$DIST" -czf "$DIST/$BASE.tar.gz" "$BASE"
install -m755 "$HERE/AppRun" "$APPDIR/AppRun"
cp "$HERE/$APP_ID.desktop" "$APPDIR/"
cp "$HERE/$APP_ID.png" "$APPDIR/"
ln -s "$APP_ID.png" "$APPDIR/.DirIcon"
verified_download() {
  local url="$1" dest="$2" digest="$3"
  if [ ! -f "$dest" ] || ! printf '%s  %s\n' "$digest" "$dest" | sha256sum -c --status 2>/dev/null; then
    curl --fail --location --retry 3 "$url" -o "$dest.part"
    printf '%s  %s\n' "$digest" "$dest.part" | sha256sum -c -
    mv "$dest.part" "$dest"
  fi
}
CACHE="$CARGO_TARGET_DIR/appimage-tools"
mkdir -p "$CACHE"
TOOL="$CACHE/appimagetool-$TOOL_VERSION-$ARCH.AppImage"
RUNTIME="$CACHE/type2-runtime-$RUNTIME_VERSION-$ARCH"
verified_download "https://github.com/AppImage/appimagetool/releases/download/$TOOL_VERSION/appimagetool-$ARCH.AppImage" "$TOOL" "$TOOL_SHA256"
verified_download "https://github.com/AppImage/type2-runtime/releases/download/$RUNTIME_VERSION/runtime-$ARCH" "$RUNTIME" "$RUNTIME_SHA256"
chmod +x "$TOOL"
UPDATE_INFO="${UPDATE_INFO:-zsync|$BASE.AppImage.zsync}"
if [ "$UPDATE_INFO" = "zsync|$BASE.AppImage.zsync" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
  UPDATE_INFO="gh-releases-zsync|${GITHUB_REPOSITORY%%/*}|${GITHUB_REPOSITORY#*/}|latest|brossh-*-linux-$ARCH.AppImage.zsync"
fi
OUT="$DIST/$BASE.AppImage"
rm -f "$OUT.zsync"
(cd "$DIST" && ARCH="$ARCH" APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" --no-appstream \
  --runtime-file "$RUNTIME" -u "$UPDATE_INFO" "$APPDIR" "$OUT")
test -s "$OUT.zsync"
(cd "$DIST" && sha256sum "$BASE.AppImage" "$BASE.AppImage.zsync" "$BASE.tar.gz" > "$BASE.sha256")
ls -lh "$OUT" "$OUT.zsync" "$DIST/$BASE.tar.gz"
