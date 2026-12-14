#!/usr/bin/env bash












set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$ROOT/target/x86_64-unknown-linux-musl/release/brossh"
G="$ROOT/target/glibc217/release/brossh-gui"
RT=/tmp/brossh-rt
HDIR=/tmp/brossh-home
MASTER='test-master-123'
VM_HOST=127.0.0.2
VM_PORT=2213
VM_USER=root
VM_PASS="${BROSSH_TEST_VM_PASS:?set BROSSH_TEST_VM_PASS to the root password of the throw-away test VM}"
PROFILE=deb13

PASS=0; FAIL=0; RESULTS=()

env_run() { XDG_RUNTIME_DIR="$RT" HOME="$HDIR" "$@"; }


run() {
    local name=$1; shift
    printf '%-42s ' "[$name]"
    local out rc
    out=$(timeout 30 env XDG_RUNTIME_DIR="$RT" HOME="$HDIR" "$@" 2>&1); rc=$?
    if [ $rc -eq 0 ] && ! printf '%s' "$out" | grep -qiE '^error| failed|not running|permission denied'; then
        printf 'PASS\n'; PASS=$((PASS+1)); RESULTS+=("PASS $name")
    else
        printf 'FAIL (rc=%s: %s)\n' "$rc" "$(printf '%s' "$out" | head -1)"
        FAIL=$((FAIL+1)); RESULTS+=("FAIL $name")
    fi
}


expect() {
    local name=$1 needle=$2; shift 2
    printf '%-42s ' "[$name]"
    local out rc
    out=$(timeout 30 env XDG_RUNTIME_DIR="$RT" HOME="$HDIR" "$@" 2>&1); rc=$?
    if [ $rc -eq 0 ] && printf '%s' "$out" | grep -q "$needle"; then
        printf 'PASS\n'; PASS=$((PASS+1)); RESULTS+=("PASS $name")
    else
        printf 'FAIL (rc=%s: %s)\n' "$rc" "$(printf '%s' "$out" | head -1)"
        FAIL=$((FAIL+1)); RESULTS+=("FAIL $name")
    fi
}


stdin_expect() {
    local name=$1 needle=$2 sin=$3; shift 3
    printf '%-42s ' "[$name]"
    local out rc
    out=$(printf '%s\n' "$sin" | timeout 30 env XDG_RUNTIME_DIR="$RT" HOME="$HDIR" "$@" 2>&1); rc=$?
    if [ $rc -eq 0 ] && printf '%s' "$out" | grep -q "$needle"; then
        printf 'PASS\n'; PASS=$((PASS+1)); RESULTS+=("PASS $name")
    else
        printf 'FAIL (rc=%s: %s)\n' "$rc" "$(printf '%s' "$out" | head -1)"
        FAIL=$((FAIL+1)); RESULTS+=("FAIL $name")
    fi
}

banner() { echo "=== конвейер тестирования brossh ==="; }

start_core() {
    rm -rf "$RT" "$HDIR"; mkdir -p "$RT/brossh" "$HDIR"
    env_run "$G" --headless <<< "$MASTER" > /tmp/brossh-core.log 2>&1 &
    CORE_PID=$!
    for _ in $(seq 1 20); do
        [ -S "$RT/brossh/control.sock" ] && return 0
        sleep 0.3
    done
    echo "не удалось поднять Core (см. /tmp/brossh-core.log)"; exit 2
}

stop_core() {
    env_run "$G" ctrl exit >/dev/null 2>&1
    kill "$CORE_PID" 2>/dev/null
    sleep 0.5
    rm -f "$RT/brossh/control.sock"
}

only=${1:-all}

banner
[ -x "$B" ] || { echo "нет brossh: $B"; exit 2; }
[ -x "$G" ] || { echo "нет brossh-gui: $G"; exit 2; }

if [ "$only" = all ] || [ "$only" = standalone ]; then
    echo "--- standalone (без Core) ---"
fi

if [ "$only" = all ] || [ "$only" = core ]; then
    echo "--- Core CRUD (headless) ---"
    start_core
    stdin_expect "profile create (VM)" "stored" "$VM_PASS" "$B" profile create --host "$VM_HOST" --port "$VM_PORT" --user "$VM_USER" --password-stdin "$PROFILE"
    expect "profile list"          '"name"' "$B" profile list
    rm -f /tmp/brossh-export.json
    run   "export-profiles"        "$B" export-profiles /tmp/brossh-export.json
    run   "profile delete"         "$B" profile delete "$PROFILE"
    run   "import-profiles"        "$B" import-profiles /tmp/brossh-export.json
    expect "profile restored"      '"name"' "$B" profile list
    expect "profile update"        "revision" "$B" profile update --port "$VM_PORT" "$PROFILE"
    expect "get-profile-settings"  '"preferences"' "$B" get-profile-settings "$PROFILE"
    run   "profile dedupe"         "$B" profile dedupe
    expect "key generate"          '"fingerprint"' "$B" key generate test-key
    run   "app-settings get"       "$B" app-settings get
    run   "app-settings get-proxy" "$B" app-settings get-proxy
    rm -f /tmp/brossh-one.vssh
    expect "export-profile-file"   "" "$B" export-profile-file --password seal-pass "$PROFILE" /tmp/brossh-one.vssh
    expect "inspect-profile-file"  '"host"' "$B" inspect-profile-file --password seal-pass /tmp/brossh-one.vssh
    run   "profile delete"         "$B" profile delete "$PROFILE"
    expect "import-profile-file"   "" "$B" import-profile-file --password seal-pass /tmp/brossh-one.vssh
    expect "profile file restored" '"name"' "$B" profile list
    stdin_expect "set-ftp-password" "" "ftp-pass-123" "$B" set-ftp-password "$PROFILE"
    run   "clear-profile-password" "$B" clear-profile-password "$PROFILE"
    stop_core
fi

if [ "$only" = all ] || [ "$only" = session ]; then
    echo "--- live SSH-сессия (VM debian13) ---"
    start_core
    stdin_expect "profile create (VM)" "stored" "$VM_PASS" "$B" profile create --host "$VM_HOST" --port "$VM_PORT" --user "$VM_USER" --password-stdin "$PROFILE"
    expect "ctrl login"          "connected" "$G" ctrl login "$PROFILE"
    sleep 3
    expect "ctrl list-sessions"  '"alive": true' "$G" ctrl list-sessions
    expect "sftp list /"         '"name"' "$B" sftp list "$PROFILE" /
    run   "sftp make-dir"        "$B" sftp make-dir "$PROFILE" /tmp/brossh-sftp-test
    expect "sftp hash"           '"hex"' "$B" sftp hash "$PROFILE" sha256 /etc/hostname
    run   "sftp remove-dir"      "$B" sftp remove-dir "$PROFILE" /tmp/brossh-sftp-test
    run   "terminal open"        "$B" terminal open 1
    run   "terminal list"        "$B" terminal list
    run   "tunnel apply"         "$B" tunnel apply "$PROFILE"
    run   "services proxy-status" "$B" services proxy-status
    run   "rdp list"             "$B" rdp list
    expect "ctrl logout"         "" "$G" ctrl logout "$PROFILE"
    stop_core
fi

echo "=== сводка ==="
for r in "${RESULTS[@]}"; do echo "  $r"; done
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
