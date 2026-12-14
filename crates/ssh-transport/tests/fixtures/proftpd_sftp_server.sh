#!/bin/sh








set -eu
PROFTPD=$1 ROOT=$2 W=$3
mkdir -p "$W"
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
ssh-keygen -q -t rsa -b 2048 -m PEM -f "$W/hostkey_rsa" -N "" >/dev/null
HASH=$(openssl passwd -6 pw)
echo "tester:$HASH:$(id -u):$(id -g)::$ROOT:/bin/sh" > "$W/passwd"
echo "testers:x:$(id -g):tester" > "$W/group"
chmod 600 "$W/passwd" "$W/group" "$W/hostkey_rsa"
cat > "$W/proftpd.conf" <<CONF
ServerType standalone
DefaultServer on
DefaultAddress 127.0.0.1
Port $PORT
UseIPv6 off
User $(id -un)
Group $(id -gn)
ScoreboardFile $W/scoreboard
PidFile $W/proftpd.pid
DelayTable none
WtmpLog off
TransferLog none
RequireValidShell off
# FTP-style policy that also governs SFTP OPEN: allow writing existing
# files and resuming at an offset, as the tests do.
AllowOverwrite on
AllowStoreRestart on
AuthOrder mod_auth_file.c
AuthUserFile $W/passwd
AuthGroupFile $W/group
<IfModule mod_sftp.c>
  SFTPEngine on
  SFTPLog $W/sftp.log
  SFTPHostKey $W/hostkey_rsa
  SFTPAuthMethods password
  SFTPClientMatch ".*" sftpProtocolVersion 1-6
</IfModule>
CONF
echo "PORT $PORT"
exec "$PROFTPD" -n -q -c "$W/proftpd.conf"
