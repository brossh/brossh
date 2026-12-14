#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "$(uname -m)" in
  x86_64|aarch64) ;;
  *) echo 'AppImage builds support x86_64 and aarch64' >&2; exit 2 ;;
esac
command -v docker >/dev/null || { echo 'Docker is required on the build machine' >&2; exit 1; }
docker build -f "$ROOT/packaging/linux/Dockerfile" -t brossh-appimage-builder:ubuntu24.04 "$ROOT/packaging/linux"
docker run --rm --user "$(id -u):$(id -g)" \
  --env HOME=/tmp --env CARGO_HOME=/work/target/appimage-cargo \
  --env CARGO_TARGET_DIR=/work/target/appimage-portable \
  --env CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" \
  --volume "$ROOT:/work" --workdir /work \
  brossh-appimage-builder:ubuntu24.04 bash packaging/linux/package.sh
