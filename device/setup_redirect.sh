#!/system/bin/sh
# Copyright (c) 2026 Nyxarion. All rights reserved.
# setup_redirect.sh - route one app's TCP traffic to a local port for adb reverse
#
# Usage:
#   sh setup_redirect.sh <package> <port> [port...]
#
# Environment (optional):
#   BLOCK_QUIC=1   also reject UDP/443 for this uid (forces TCP when the app
#                  would otherwise use HTTP/3)
#
# Run as root. Pair with:
#   adb reverse tcp:<port> tcp:<port>
#
# Assumes Burp listens on 127.0.0.1:<port> with "Support invisible proxying".

PKG="$1"
shift 2>/dev/null

if [ -z "$PKG" ] || [ -z "$1" ]; then
  echo "usage: $0 <package> <port> [port...]"
  exit 1
fi

UID_=$(dumpsys package "$PKG" 2>/dev/null | grep -m1 'userId=' | sed 's/.*userId=//' | tr -d ' \r')
if [ -z "$UID_" ]; then
  echo "error: package not installed or no uid found: $PKG"
  exit 1
fi

IPT=iptables
if ! command -v iptables >/dev/null 2>&1; then
  if [ -x /system/bin/iptables ]; then
    IPT=/system/bin/iptables
  else
    echo "error: iptables not found on this device"
    exit 1
  fi
fi

# Remove any pre-existing rule for this uid/port (loop: duplicates possible)
del_rule() {
  while "$IPT" -t nat -D OUTPUT "$@" 2>/dev/null; do :; done
}

echo "package=$PKG uid=$UID_"

for P in "$@"; do
  # clean slate for this port
  del_rule -p tcp -m owner --uid-owner "$UID_" --dport "$P" -j REDIRECT --to-ports "$P"
  del_rule -p tcp -m owner --uid-owner "$UID_" --dport "$P" -j REDIRECT --to-ports 8080

  "$IPT" -t nat -A OUTPUT -p tcp -m owner --uid-owner "$UID_" \
    --dport "$P" -j REDIRECT --to-ports "$P" || {
      echo "error: failed to add rule for port $P"
      exit 1
    }
  echo "  tcp/$P -> 127.0.0.1:$P"
done

if [ "$BLOCK_QUIC" = "1" ]; then
  while "$IPT" -D OUTPUT -p udp -m owner --uid-owner "$UID_" \
        --dport 443 -j REJECT 2>/dev/null; do :; done
  "$IPT" -A OUTPUT -p udp -m owner --uid-owner "$UID_" --dport 443 -j REJECT
  echo "  udp/443 rejected (QUIC disabled for this uid)"
fi

echo "--- nat OUTPUT ---"
"$IPT" -t nat -S OUTPUT
