#!/usr/bin/env bash




set -euo pipefail
cd "$(dirname "$0")/.."
CTL=/home/devops/sshtest/ctl.sh
"$CTL" status >/dev/null 2>&1 && [ "$("$CTL" status)" = running ] || "$CTL" start
echo "stand: $("$CTL" status)"

export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
BROSSH_TEST_SERVER=1 \
  cargo test -p gui --test test_server -- --ignored --test-threads=1
BROSSH_TEST_HOST=127.0.0.1 BROSSH_TEST_PORT=2222 BROSSH_TEST_USER=vsshtest \
BROSSH_TEST_PASSWORD=vsshtest BROSSH_TEST_KEY=/home/devops/sshtest/keys/id_ed25519 \
  cargo test -p ssh-transport --test live -- --ignored --test-threads=1
