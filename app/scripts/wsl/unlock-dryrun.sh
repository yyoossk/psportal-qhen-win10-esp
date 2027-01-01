#!/usr/bin/env bash
# READ-ONLY preflight for the bootloader unlock: pushes qhen_unlock and runs --install --dry-run.
# Usage: PORTAL_IP=<PORTAL_IP> ./unlock-dryrun.sh
set -uo pipefail
PORTAL_IP="${PORTAL_IP:?set PORTAL_IP to the Portal LAN address}"
export ANDROID_ADB_SERVER_PORT="${ANDROID_ADB_SERVER_PORT:-5038}"
cd "$HOME/Q-HEN" || exit 1

timeout 120 adb connect "$PORTAL_IP:5555" || { echo "ERROR: adb connect to $PORTAL_IP:5555 failed; unlock dry-run cannot proceed without the connection" >&2; exit 6; }
timeout 600 adb -s "$PORTAL_IP:5555" push android/qhen_unlock/qhen_unlock /data/local/tmp/ || exit 2
timeout 120 adb -s "$PORTAL_IP:5555" shell chmod 755 /data/local/tmp/qhen_unlock || exit 3
timeout 600 adb -s "$PORTAL_IP:5555" shell /data/local/tmp/qhen_unlock --install --dry-run
rc=$?
echo "DRYRUN_RC=$rc"
exit "$rc"
