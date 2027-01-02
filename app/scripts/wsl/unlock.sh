#!/usr/bin/env bash
# DESTRUCTIVE: bootloader unlock + qhen_init/patched recovery install.
# Wipes the Portal, reboots it 3x automatically - keep it on the charger, never unplug it mid-run.
# Run unlock-dryrun.sh first and read its output.
# Usage: PORTAL_IP=<PORTAL_IP> ./unlock.sh
set -uo pipefail
PORTAL_IP="${PORTAL_IP:?set PORTAL_IP to the Portal LAN address}"
export ANDROID_ADB_SERVER_PORT="${ANDROID_ADB_SERVER_PORT:-5038}"
cd "$HOME/Q-HEN" || exit 1

timeout 120 adb connect "$PORTAL_IP:5555" || { echo "ERROR: adb connect to $PORTAL_IP:5555 failed; unlock cannot proceed without the connection" >&2; exit 6; }
# Always push: an existence-only guard would run whatever stale
# qhen_unlock binary an earlier session left on the device for this
# destructive --install, so push and chmod unconditionally (as
# unlock-dryrun.sh and decrypt.sh do).
timeout 600 adb -s "$PORTAL_IP:5555" push android/qhen_unlock/qhen_unlock /data/local/tmp/ || exit 2
timeout 120 adb -s "$PORTAL_IP:5555" shell chmod 755 /data/local/tmp/qhen_unlock || exit 3

echo "=== $(date -Is) unlock start ($PORTAL_IP)"
# Expect: firmware _b -> _a synced, init_boot_a/recovery_a/vbmeta*_a written, Cold AVB OK on _a,
# slot switch, then a reboot. The adb shell usually returns non-zero because the device reboots.
# Capture the payload's combined output and echo it through to this
# script's own output, so the app log keeps what the tool printed.
# UNLOCK_RAN is the marker contract: it is echoed only AFTER the
# qhen_unlock invocation returns (after the push/chmod above) and
# only once the failure checks below have passed, so
# the app can require proof the unlock command actually ran - not
# merely that it was about to run. The marker proves the tool
# started and ran to a tolerated completion (see the rc handling
# below); the unlock outcome itself is device-side and is not
# proven by this marker.
_unlock_output="$(timeout 600 adb -s "$PORTAL_IP:5555" shell /data/local/tmp/qhen_unlock --install 2>&1)"
rc=$?
if [ -n "$_unlock_output" ]; then
  printf '%s\n' "$_unlock_output"
fi
# A timeout (124) means the command never ran to its end, 127 means
# the command was not found, and 126 means it was found but is not
# executable; all three fail. Other non-zero codes keep the
# reboot-tolerant behaviour ONLY when the payload demonstrably
# started, i.e. it produced output before the reboot disconnect made
# the shell's own code meaningless: an instant, silent non-zero exit
# (bad binary / bad arguments class) produced no output and fails.
if [ "$rc" -eq 124 ]; then
  echo "ERROR: qhen_unlock timed out (rc=124); the unlock command did not run to its end" >&2
  exit 124
fi
if [ "$rc" -eq 127 ]; then
  echo "ERROR: qhen_unlock could not be executed at all (rc=127); the unlock command did not run" >&2
  exit 127
fi
if [ "$rc" -eq 126 ]; then
  echo "ERROR: qhen_unlock was found but could not be executed (rc=126); the unlock command did not run" >&2
  exit 126
fi
if [ "$rc" -ne 0 ] && [ -z "$_unlock_output" ]; then
  echo "ERROR: qhen_unlock exited with rc=$rc without producing any output; the unlock command did not demonstrably start (bad binary or bad arguments), so this failure is not covered by the reboot-tolerant behaviour" >&2
  exit "$rc"
fi
# All failure checks passed: the payload ran to a tolerated
# completion, so only now emit the UNLOCK_RAN success marker.
echo "UNLOCK_RAN"
echo "UNLOCK_CMD_RC=$rc"
echo "=== $(date -Is) unlock end (the Portal reboots 3x; it is wiped and leaves the network)"
exit 0
