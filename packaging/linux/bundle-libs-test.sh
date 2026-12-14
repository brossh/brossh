#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/source libs" "$WORK/AppDir/usr/bin"
cat > "$WORK/bar.c" <<'C'
int bar(void) { return 41; }
C
cat > "$WORK/foo.c" <<'C'
extern int bar(void); int foo(void) { return bar() + 1; }
C
cat > "$WORK/main.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
extern int foo(void); int main(void) {
    printf("%d\n", foo());
    return system("test \"${LD_LIBRARY_PATH-}\" = \"${EXPECT_LD-}\"") != 0;
}
C
gcc -shared -fPIC -Wl,-soname,libbrossh-test-bar.so.1 -o "$WORK/source libs/libbrossh-test-bar.so.1.0" "$WORK/bar.c"
ln -s libbrossh-test-bar.so.1.0 "$WORK/source libs/libbrossh-test-bar.so.1"
ln -s libbrossh-test-bar.so.1 "$WORK/source libs/libbrossh-test-bar.so"
gcc -shared -fPIC -Wl,-soname,libbrossh-test-foo.so.1 -Wl,-rpath,'$ORIGIN' -L"$WORK/source libs" -o "$WORK/source libs/libbrossh-test-foo.so.1.0" "$WORK/foo.c" -lbrossh-test-bar
ln -s libbrossh-test-foo.so.1.0 "$WORK/source libs/libbrossh-test-foo.so.1"
ln -s libbrossh-test-foo.so.1 "$WORK/source libs/libbrossh-test-foo.so"
gcc -o "$WORK/main" "$WORK/main.c" -L"$WORK/source libs" -lbrossh-test-foo -Wl,-rpath,"$WORK/source libs"
mkdir -p "$WORK/alternate"
printf '%s\n' 'int foo(void) { return 7; }' > "$WORK/alternate/foo.c"
gcc -shared -fPIC -Wl,-soname,libbrossh-test-foo.so.1 -o "$WORK/alternate/libbrossh-test-foo.so.1" "$WORK/alternate/foo.c"
ln -s libbrossh-test-foo.so.1 "$WORK/alternate/libbrossh-test-foo.so"
gcc -o "$WORK/alternate/main" "$WORK/main.c" -L"$WORK/alternate" -lbrossh-test-foo -Wl,-rpath,"$WORK/alternate"
if bash "$HERE/bundle-libs.sh" "$WORK/conflict" "$WORK/main" "$WORK/alternate/main" >"$WORK/conflict.log" 2>&1; then
    echo 'conflicting SONAME was accepted' >&2; exit 1
fi
grep -q 'Conflicting libraries' "$WORK/conflict.log"
cp "$WORK/main" "$WORK/AppDir/usr/bin/brossh-gui"
cp "$WORK/main" "$WORK/AppDir/usr/bin/brossh"
bash "$HERE/bundle-libs.sh" "$WORK/AppDir/usr/lib" "$WORK/main"
bash "$HERE/relocate-libs.sh" "$WORK/AppDir"
test -e "$WORK/AppDir/usr/lib/libbrossh-test-foo.so.1"
test -e "$WORK/AppDir/usr/lib/libbrossh-test-bar.so.1"
test ! -e "$WORK/AppDir/usr/lib/libc.so.6"
readelf -d "$WORK/AppDir/usr/bin/brossh-gui" | grep -F '$ORIGIN/../lib' >/dev/null
readelf -d "$WORK/AppDir/usr/lib/libbrossh-test-foo.so.1" | grep -F '$ORIGIN' >/dev/null
cp "$HERE/AppRun" "$WORK/AppDir/AppRun"
mv "$WORK/source libs" "$WORK/hidden-libs"
test "$(env -u LD_LIBRARY_PATH -u EXPECT_LD sh "$WORK/AppDir/AppRun")" = 42
test "$(LD_LIBRARY_PATH="$WORK/user libs" EXPECT_LD="$WORK/user libs" sh "$WORK/AppDir/AppRun")" = 42
env -u LD_LIBRARY_PATH ldd "$WORK/AppDir/usr/bin/brossh-gui" > "$WORK/ldd.log"
grep -F "$WORK/AppDir/usr/bin/../lib/libbrossh-test-bar.so.1" "$WORK/ldd.log" >/dev/null
if bash "$HERE/bundle-libs.sh" "$WORK/missing" "$WORK/main" >"$WORK/missing.log" 2>&1; then
    echo 'missing dependency was accepted' >&2; exit 1
fi
grep -q 'not found' "$WORK/missing.log"
echo 'Bundled ELF dependencies, transitive closure, AppRun search path, missing libraries and SONAME conflict tests passed'
