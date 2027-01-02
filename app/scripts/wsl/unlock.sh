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
# Stream the payload's STDOUT live through tee to a temp file, so
# the app log shows what the tool prints as it runs (a $(...)
# capture would withhold it all until the payload exits and lose
# it entirely if this script were killed mid-payload), while the
# temp file afterwards proves whether the payload produced any
# stdout at all. The payload's STDERR is kept in a SEPARATE temp
# file: adb writes its own transport diagnostics (e.g. "error:
# device ... not found", "error: closed") to stderr when the
# shell fails before the payload ever executes, so stderr must
# never count as payload output - it is echoed through for
# diagnostics only after the invocation returns.
# UNLOCK_RAN is the marker contract: it is echoed only AFTER the
# qhen_unlock invocation returns (after the push/chmod above) and
# only once the failure checks below have passed, so
# the app can require proof the unlock command actually ran - not
# merely that it was about to run. The marker proves the tool
# started and ran to a tolerated completion (see the rc handling
# below); the unlock outcome itself is device-side and is not
# proven by this marker.
_unlock_stdout_file="$(mktemp)" || { echo "ERROR: could not create a temp file for the qhen_unlock output; the unlock command was not run" >&2; exit 1; }
_unlock_stderr_file="$(mktemp)" || { rm -f "$_unlock_stdout_file"; echo "ERROR: could not create a temp file for the qhen_unlock diagnostics; the unlock command was not run" >&2; exit 1; }
trap 'rm -f "$_unlock_stdout_file" "$_unlock_stderr_file"' EXIT
timeout 600 adb -s "$PORTAL_IP:5555" shell /data/local/tmp/qhen_unlock --install 2>"$_unlock_stderr_file" | tee "$_unlock_stdout_file"
# Capture BOTH pipeline statuses in one immediate expansion:
# PIPESTATUS is overwritten by the next command that runs, so it
# must be read here, before anything else executes.
_unlock_ps=("${PIPESTATUS[@]}")
rc=${_unlock_ps[0]}
tee_rc=${_unlock_ps[1]:-0}
# The payload has returned; only now echo its captured stderr
# through to this script's output, for diagnostics.
if [ -s "$_unlock_stderr_file" ]; then
  cat "$_unlock_stderr_file"
fi
# tee is the capture half of the pipeline: if it failed (e.g. the
# capture file could not be written), the payload's stdout pipe
# broke, the payload may have been killed by SIGPIPE (rc 141 -
# not one of the rejected codes below), and the capture file
# holds only a partial stream, so a non-empty capture proves
# nothing. That is a local capture failure, never the
# reboot-tolerant path: fail here regardless of the payload's
# own rc or of what the capture file contains.
if [ "$tee_rc" -ne 0 ]; then
  echo "ERROR: capturing the qhen_unlock output failed (tee exited with rc=$tee_rc); the capture file may be incomplete, so this run cannot be treated as a completed unlock" >&2
  exit "$tee_rc"
fi
if [ -s "$_unlock_stdout_file" ]; then
  _unlock_started=1
else
  _unlock_started=0
fi
# A timeout (124) means the command never ran to its end, 127 means
# the command was not found, and 126 means it was found but is not
# executable; all three fail. Other non-zero codes keep the
# reboot-tolerant behaviour ONLY when the payload demonstrably
# started, i.e. it produced output on stdout before the reboot
# disconnect made the shell's own code meaningless: an instant,
# silent non-zero exit (bad binary / bad arguments class) produced
# no stdout and fails.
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
if [ "$rc" -ne 0 ] && [ "$_unlock_started" -eq 0 ]; then
  echo "ERROR: qhen_unlock exited with rc=$rc without producing any output on stdout; the unlock command did not demonstrably start (bad binary, bad arguments, or the adb transport failed before the payload executed), so this failure is not covered by the reboot-tolerant behaviour" >&2
  exit "$rc"
fi
if [ "$_unlock_started" -eq 0 ]; then
  echo "ERROR: qhen_unlock produced no output on stdout; the unlock command did not demonstrably start, so success is not reported" >&2
  exit 1
fi
# All failure checks passed: the payload ran to a tolerated
# completion, so only now emit the UNLOCK_RAN success marker.
echo "UNLOCK_RAN"
echo "UNLOCK_CMD_RC=$rc"
echo "=== $(date -Is) unlock end (the Portal reboots 3x; it is wiped and leaves the network)"
exit 0
