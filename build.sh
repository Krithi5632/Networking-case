#!/bin/bash
# build.sh - does EVERYTHING needed to run MiniMail (no demo.sh needed):
#   1. compiles mailserver and mailclient
#   2. creates the TLS certificate
#   3. creates config files, user accounts and routing tables
# Safe to run again: existing config/user files are kept (delete them to reset).
#
# Prereq (RHEL):  sudo dnf install -y gcc openssl openssl-devel
cd "$(dirname "$0")" || exit 1
umask 077

echo "[1/4] Compiling..."
CFLAGS="-O2 -Wall -D_GNU_SOURCE -pthread"
gcc $CFLAGS -o mailserver server.c common.c -lssl -lcrypto -lpthread 2>/dev/null || { echo "Server build failed. Run: gcc $CFLAGS -o mailserver server.c common.c -lssl -lcrypto -lpthread"; exit 1; }
gcc $CFLAGS -o mailclient client.c common.c -lssl -lcrypto 2>/dev/null || { echo "Client build failed. Run: gcc $CFLAGS -o mailclient client.c common.c -lssl -lcrypto"; exit 1; }

echo "[2/4] TLS certificate..."
if [ ! -f server.crt ] || [ ! -f server.key ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -keyout server.key -out server.crt \
      -days 365 -subj "/CN=mail.minimail.local" >/dev/null 2>&1 \
      || { echo "openssl failed - is it installed?"; exit 1; }
fi

echo "[3/4] Config files..."
[ -f serverA.conf ] || cat > serverA.conf <<'EOF'
# Organization A : hcltech.com + college.edu
hostname=mail.hcltech.com
port=2525
datadir=./dataA
usersfile=usersA.txt
routesfile=routesA.conf
logfile=serverA.log
domains=case4.hcl.com,hcltech.com,college.edu
cert=server.crt
key=server.key
threads=4
require_tls=1
relay_tls=1
retry_interval=4
max_tries=5
max_attachment_mb=10
EOF
[ -f serverB.conf ] || cat > serverB.conf <<'EOF'
# Organization B : example.org
hostname=mail.example.org
port=2526
datadir=./dataB
usersfile=usersB.txt
routesfile=routesB.conf
logfile=serverB.log
domains=example.org
cert=server.crt
key=server.key
threads=4
require_tls=1
relay_tls=1
retry_interval=4
max_tries=5
max_attachment_mb=10
EOF

echo "[4/4] Users and routing tables..."
# user registry: address:password
touch usersA.txt usersB.txt
chmod 600 usersA.txt usersB.txt
# domain routing tables: domain host port
[ -f routesA.conf ] || cat > routesA.conf <<'EOF'
example.org 127.0.0.1 2526
EOF
[ -f routesB.conf ] || cat > routesB.conf <<'EOF'
hcltech.com 127.0.0.1 2525
college.edu 127.0.0.1 2525
case4.hcl.com 127.0.0.1 2525
EOF

cat <<'EOF'

==================== READY ====================
Open 3 terminals in this folder:

  Terminal 1:  ./mailserver -c serverA.conf
  Terminal 2:  ./mailserver -c serverB.conf
  Terminal 3:  ./mailclient

Choose Sign Up or Login in the client menu.
Enter a username to create username#case4.hcl.com on server A.
For server B use ./mailclient -p 2526 and enter a full example.org address.

Logs: serverA.log, serverB.log   Mail files: dataA/, dataB/
===============================================
EOF
