#!/usr/bin/env bash
# DESTRUCTIVE: bootloader unlock + qhen_init/patched recovery install.
# Wipes the Portal, reboots it 3x automatically - keep it on the charger, never unplug it mid-run.
# Run 11-unlock-dryrun.sh first and read its output.
# Usage: PORTAL_IP=<PORTAL_IP> ./11-unlock.sh
set -uo pipefail
PORTAL_IP="${PORTAL_IP:?set PORTAL_IP to the Portal LAN address}"
export ANDROID_ADB_SERVER_PORT="${ANDROID_ADB_SERVER_PORT:-5038}"
cd "$HOME/Q-HEN" || exit 1

echo "=== $(date -Is) unlock start ($PORTAL_IP)"
# Expect: firmware _b -> _a synced, init_boot_a/recovery_a/vbmeta*_a written, Cold AVB OK on _a,
# slot switch, then a reboot. The adb shell usually returns non-zero because the device reboots.
timeout 600 adb -s "$PORTAL_IP:5555" shell /data/local/tmp/qhen_unlock --install
echo "UNLOCK_CMD_RC=$?"
echo "=== $(date -Is) unlock end (the Portal reboots 3x; it is wiped and leaves the network)"
