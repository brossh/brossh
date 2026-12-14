#!/usr/bin/env bash
set -euo pipefail
APPDIR="${1:?usage: bundle-samba-modules.sh AppDir}"
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${SAMBA_GENSEC_DIR:-}" ]; then
    source_dir="$SAMBA_GENSEC_DIR"
else
    libdir="$(pkg-config --variable=libdir smbclient)"
    source_dir="$libdir/samba/gensec"
fi
[ -d "$source_dir" ] || { echo "Samba gensec module directory missing: $source_dir (set SAMBA_GENSEC_DIR)" >&2; exit 1; }
destination="$APPDIR/usr/lib/brossh-samba/gensec"
mkdir -p "$destination"
modules=()
while IFS= read -r -d '' module; do
    modules+=("$module")
    install -m755 "$(readlink -f "$module")" "$destination/${module##*/}"
done < <(find "$source_dir" -maxdepth 1 \( -type f -o -type l \) -name '*.so' -print0)
[ "${#modules[@]}" -gt 0 ] || { echo "No Samba gensec modules found in $source_dir" >&2; exit 1; }
bash "$HERE/bundle-libs.sh" "$APPDIR/usr/lib" "${modules[@]}"
