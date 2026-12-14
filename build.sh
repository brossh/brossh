#!/usr/bin/env bash













set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

TARGET="x86_64-unknown-linux-musl"
JOBS="${CARGO_BUILD_JOBS:-6}"
DIST="$ROOT/dist/installer"
PAYLOAD_DIR="$DIST/payload"


GLIBC217_DIR="$ROOT/target/glibc217"
GNUC="${GNUC:-x86_64-linux-gnu-gcc}"
GNUXX="${GNUXX:-x86_64-linux-gnu-g++}"

say() { printf '%s\n' "$*" >&2; }


build_musl() {
    say "== musl: cli (brossh), installer (headless)"
    CARGO_BUILD_JOBS="$JOBS" cargo build --release --target "$TARGET" \
        -p cli -p installer --no-default-features
}


build_gui() {
    say "== glibc >= 2.17: gui (brossh-gui), installer (GUI)"
    CARGO_TARGET_DIR="$GLIBC217_DIR" \
    CC="$GNUC" CXX="$GNUXX" \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$GNUC" \
    CARGO_BUILD_JOBS="$JOBS" cargo build --release -p gui -p installer
}


dist() {
    mkdir -p "$DIST" "$PAYLOAD_DIR"
    cp "$GLIBC217_DIR/release/brossh-installer" "$DIST/brossh-installer"
    chmod +x "$DIST/brossh-installer"
    cp "$GLIBC217_DIR/release/brossh-gui" "$PAYLOAD_DIR/brossh-gui"
    cp "target/$TARGET/release/brossh" "$PAYLOAD_DIR/brossh"
    say "дистрибутив готов: $DIST"
    find "$DIST" -maxdepth 2 -type f -printf '  %P  %s bytes\n' | sort
}

build_musl
build_gui
dist
