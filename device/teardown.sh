#!/system/bin/sh
# Copyright (c) 2026 Nyxarion. All rights reserved.
# teardown.sh - remove redirect rules created by setup_redirect.sh
#
# Usage:
#   sh teardown.sh <package> <port> [port...]
#
# Run as root.

PKG="$1"
shift 2>/dev/null

if [ -z "$PKG" ] || [ -z "$1" ]; then
  echo "usage: $0 <package> <port> [port...]"
  exit 1
fi

UID_=$(dumpsys package "$PKG" 2>/dev/null | grep -m1 'userId=' | sed 's/.*userId=//' | tr -d ' \r')
if [ -z "$UID_" ]; then
  echo "error: package not installed: $PKG"
  exit 1
fi

IPT=iptables
command -v iptables >/dev/null 2>&1 || IPT=/system/bin/iptables

del_rule() {
  while "$IPT" -t nat -D OUTPUT "$@" 2>/dev/null; do :; done
}

echo "package=$PKG uid=$UID_"

for P in "$@"; do
  del_rule -p tcp -m owner --uid-owner "$UID_" --dport "$P" -j REDIRECT --to-ports "$P"
  del_rule -p tcp -m owner --uid-owner "$UID_" --dport "$P" -j REDIRECT --to-ports 8080
  echo "  removed rules for tcp/$P"
done

while "$IPT" -D OUTPUT -p udp -m owner --uid-owner "$UID_" --dport 443 -j REJECT 2>/dev/null; do :; done

echo "--- nat OUTPUT ---"
"$IPT" -t nat -S OUTPUT
