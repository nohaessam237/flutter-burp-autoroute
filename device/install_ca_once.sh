#!/system/bin/sh
# Copyright (c) 2026 Nyxarion. All rights reserved.
# install_ca_once.sh - bind-mount a system CA store containing one extra cert
#
# Usage:
#   sh install_ca_once.sh /data/local/tmp/<hash>.0
#
# Run as root IN THE GLOBAL MOUNT NAMESPACE so every app sees it:
#   adb shell su -M -c 'sh /data/local/tmp/install_ca_once.sh /data/local/tmp/<hash>.0'
#
# Lost on reboot. For a persistent install use the Magisk module instead.

SRC="$1"
if [ ! -f "$SRC" ]; then
  echo "error: cert file not found: $SRC"
  exit 1
fi

NAME=$(basename "$SRC")
case "$NAME" in
  *.0) ;;
  *) echo "error: filename must be <subject_hash_old>.0, got: $NAME"; exit 1 ;;
esac

TARGET=$(readlink -f /system/etc/security/cacerts 2>/dev/null)
[ -z "$TARGET" ] && TARGET=/system/etc/security/cacerts

if [ ! -d "$TARGET" ]; then
  echo "error: CA store not found at $TARGET"
  exit 1
fi

STAGE=/data/local/tmp/cacerts_stage
rm -rf "$STAGE"
mkdir -p "$STAGE"

cp "$TARGET"/* "$STAGE"/ 2>/dev/null
cp "$SRC" "$STAGE/$NAME"

chmod 644 "$STAGE"/* 2>/dev/null
chown root:root "$STAGE"/* 2>/dev/null
chcon -R u:object_r:system_file:s0 "$STAGE" 2>/dev/null

mount -o bind "$STAGE" "$TARGET" || {
  echo "error: bind mount failed"
  exit 1
}

echo "mounted $STAGE over $TARGET"
echo "cert count: $(ls "$STAGE" | wc -l)"
echo "cert present: $(ls "$STAGE/$NAME" 2>/dev/null || echo NO)"
echo "note: restart the target app so it re-reads the trust store"
