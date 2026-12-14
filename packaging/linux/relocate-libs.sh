#!/usr/bin/env bash


set -euo pipefail
APPDIR="${1:?usage: relocate-libs.sh AppDir}"
command -v patchelf >/dev/null || { echo 'patchelf is required for relocatable libraries' >&2; exit 1; }
for binary in "$APPDIR/usr/bin/brossh-gui" "$APPDIR/usr/bin/brossh"; do
    [ -f "$binary" ] || { echo "ELF not found: $binary" >&2; exit 1; }
    if readelf -d "$binary" 2>/dev/null | grep -q '(NEEDED)'; then
        patchelf --force-rpath --set-rpath '$ORIGIN/../lib' "$binary"
        readelf -d "$binary" | grep -F '[$ORIGIN/../lib]' >/dev/null || {
            echo "Failed to set relocatable RUNPATH on $binary" >&2; exit 1;
        }
    fi
done
if [ -d "$APPDIR/usr/lib" ]; then
    while IFS= read -r -d '' library; do
        relative="${library#"$APPDIR/usr/lib/"}"
        parent="${relative%/*}"
        runpath='$ORIGIN'
        if [ "$parent" != "$relative" ]; then
            IFS='/' read -ra parts <<< "$parent"
            for _ in "${parts[@]}"; do runpath="$runpath/.."; done
        fi
        patchelf --force-rpath --set-rpath "$runpath" "$library"
        readelf -d "$library" | grep -F "[$runpath]" >/dev/null || {
            echo "Failed to set relocatable RUNPATH on $library" >&2; exit 1;
        }
    done < <(find "$APPDIR/usr/lib" -type f -print0)
fi
for binary in "$APPDIR/usr/bin/brossh-gui" "$APPDIR/usr/bin/brossh"; do
    if ! readelf -d "$binary" 2>/dev/null | grep -q '(NEEDED)'; then continue; fi
    if ! resolved="$(env -u LD_LIBRARY_PATH -u LD_PRELOAD ldd "$binary" 2>&1)"; then
        echo "Cannot verify dependencies of $binary: $resolved" >&2; exit 1
    fi
    while IFS= read -r line; do
        line="${line#"${line%%[![:space:]]*}"}"
        [[ "$line" == *' => '* ]] || continue
        name="${line%%[[:space:]]*}"
        rest="${line#* => }"
        if [[ "$rest" == 'not found'* ]]; then
            echo "Missing dependency after relocation: $name" >&2; exit 1
        fi
        if [ -e "$APPDIR/usr/lib/$name" ]; then
            actual="${rest% \(0x*}"
            if [ "$(readlink -f "$actual")" != "$(readlink -f "$APPDIR/usr/lib/$name")" ]; then
                echo "Bundled dependency $name resolved outside AppDir: $actual" >&2; exit 1
            fi
        fi
    done <<< "$resolved"
done
