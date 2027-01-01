#!/usr/bin/env bash
# DESTRUCTIVE: bootloader unlock + qhen_init/patched recovery install.
# Wipes the Portal, reboots it 3x automatically - keep it on the charger, never unplug it mid-run.
# Run unlock-dryrun.sh first and read its output.
# Usage: PORTAL_IP=<PORTAL_IP> ./unlock.sh
set -uo pipefail
PORTAL_IP="${PORTAL_IP:?set PORTAL_IP to the Portal LAN address}"
export ANDROID_ADB_SERVER_PORT="${ANDROID_ADB_SERVER_PORT:-5038}"
cd "$HOME/Q-HEN" || exit 1

timeout 120 adb connect "$PORTAL_IP:5555" || exit 2
if ! timeout 120 adb -s "$PORTAL_IP:5555" shell "test -x /data/local/tmp/qhen_unlock"; then
  timeout 600 adb -s "$PORTAL_IP:5555" push android/qhen_unlock/qhen_unlock /data/local/tmp/ || exit 2
  timeout 120 adb -s "$PORTAL_IP:5555" shell chmod 755 /data/local/tmp/qhen_unlock || exit 3
fi

echo "=== $(date -Is) unlock start ($PORTAL_IP)"
# Expect: firmware _b -> _a synced, init_boot_a/recovery_a/vbmeta*_a written, Cold AVB OK on _a,
# slot switch, then a reboot. The adb shell usually returns non-zero because the device reboots.
timeout 600 adb -s "$PORTAL_IP:5555" shell /data/local/tmp/qhen_unlock --install
rc=$?
echo "UNLOCK_CMD_RC=$rc"
echo "=== $(date -Is) unlock end (the Portal reboots 3x; it is wiped and leaves the network)"
# Only a timeout (124) means the command never ran to its end;
# the reboot disconnect makes the shell's own code meaningless.
[ "$rc" -eq 124 ] && exit 124
exit 0
