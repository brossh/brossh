#!/usr/bin/env bash

set -euo pipefail
if [ "$#" -lt 2 ]; then echo "usage: $0 destination executable..." >&2; exit 2; fi
dest="$1"
shift
mkdir -p "$dest"
excluded() {
    case "$1" in
        linux-vdso.so*|ld-linux*.so*|ld-musl-*.so*|libc.so.*|libm.so.*|libmvec.so.*|libpthread.so.*|libdl.so.*|librt.so.*|libresolv.so.*|libutil.so.*|libnsl.so.1|libnss_*.so.*|libanl.so.*|libthread_db.so.*|libBrokenLocale.so.*|libmemusage.so.*|libpcprofile.so.*|libGL.so.*|libGLX.so.*|libGLX_*.so.*|libEGL.so.*|libEGL_*.so.*|libGLES*.so.*|libGLdispatch.so.*|libOpenGL.so.*|libvulkan.so.*|libvulkan_*.so.*|libdrm*.so.*|libgbm.so.*|libva*.so.*|libvdpau*.so.*|libcuda.so.*|libnvidia-*.so.*|libOpenCL.so.*) return 0 ;;
        *) return 1 ;;
    esac
}
for binary in "$@"; do
    [ -f "$binary" ] || { echo "ELF not found: $binary" >&2; exit 1; }
    readelf -h "$binary" >/dev/null 2>&1 || { echo "Not an ELF file: $binary" >&2; exit 1; }
    if ! readelf -d "$binary" 2>/dev/null | grep -q '(NEEDED)'; then continue; fi
    if ! dependencies="$(env -u LD_PRELOAD ldd "$binary" 2>&1)"; then
        echo "Cannot resolve dependencies of $binary: $dependencies" >&2; exit 1
    fi
    while IFS= read -r line; do
        line="${line#"${line%%[![:space:]]*}"}"
        [[ "$line" == *' => '* ]] || continue
        name="${line%%[[:space:]]*}"
        rest="${line#* => }"
        if [[ "$rest" == 'not found'* ]]; then
            echo "Missing dependency for $binary: $name => not found" >&2; exit 1
        fi
        excluded "${name##*/}" && continue
        case "$name" in */*|.*|'') echo "Invalid dependency name: $name" >&2; exit 1 ;; esac
        source_path="${rest% \(0x*}"
        [ -f "$source_path" ] || { echo "Cannot read dependency $name at $source_path" >&2; exit 1; }
        real_path="$(readlink -f "$source_path")"
        target="$dest/$name"
        if [ -e "$target" ]; then
            cmp -s "$real_path" "$target" || { echo "Conflicting libraries for $name: $source_path and $target" >&2; exit 1; }
        else
            install -m755 "$real_path" "$target"
        fi
        real_name="${real_path##*/}"
        if [ "$real_name" != "$name" ]; then
            alias_path="$dest/$real_name"
            if [ -e "$alias_path" ]; then
                cmp -s "$real_path" "$alias_path" || { echo "Conflicting library filename: $real_name" >&2; exit 1; }
            else
                ln -s "$name" "$alias_path"
            fi
        fi
    done <<< "$dependencies"
done
