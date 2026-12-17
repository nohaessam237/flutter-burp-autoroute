#!/system/bin/sh
# Copyright (c) 2026 Nyxarion. All rights reserved.
# post-fs-data.sh - Android 14+ (API 34+) compatibility
#
# On API 34+ the system CA store lives inside the Conscrypt APEX, which Magisk's
# magic mount does not cover. Bind the module's certs into the APEX store as well
# so apps see them.
#
# Runs very early (post-fs-data stage), before most app processes start.

MODDIR=${0%/*}
CRT_DIR="$MODDIR/system/etc/security/cacerts"
APEX_DIR=/apex/com.android.conscrypt/cacerts

[ -d "$CRT_DIR" ] || exit 0
[ -d "$APEX_DIR" ] || exit 0

for f in "$CRT_DIR"/*.0; do
  [ -e "$f" ] || continue
  b=$(basename "$f")
  mount -o bind "$f" "$APEX_DIR/$b" 2>/dev/null
  chcon u:object_r:system_file:s0 "$APEX_DIR/$b" 2>/dev/null
done

exit 0
