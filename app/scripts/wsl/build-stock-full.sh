#!/usr/bin/env bash
# Build the FULL return-to-stock 8.0.0 OTA (qhen_ota_build --stock --unpatched).
# WARNING: this also erases the Q-HEN unlock and the Q-HEN recovery.
# The unlock method is fixed in firmware 8.0.0, so after sideloading
# this package Q-HEN can NEVER be installed on this Portal again.
# This cannot be undone.
# Input: the decrypted 8.0.0 zip from the decrypt step (kept in ~/Q-HEN).
set -euo pipefail
cd "$HOME/Q-HEN" || exit 1
test -f PS_Portal_remote_player_8.0.0.zip || {
    echo "missing: PS_Portal_remote_player_8.0.0.zip (run the decrypt step first)"
    exit 1
}
timeout 3600 python3 -c "import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('PS_Portal_remote_player_8.0.0.zip') else 1)" || {
    echo "not a zip: PS_Portal_remote_player_8.0.0.zip (run the decrypt step first)"
    exit 1
}
timeout 3600 python3 -c "import zipfile,sys; sys.exit(0 if zipfile.ZipFile('PS_Portal_remote_player_8.0.0.zip').testzip() is None else 1)" || {
    echo "ERROR: input PS_Portal_remote_player_8.0.0.zip fails the zip CRC test (a member is corrupted); run the decrypt step again" >&2
    exit 1
}
# The payload writes to PS_Portal_remote_player_8.0.0_stock_full.zip.part, never directly at the canonical
# name: only a stale .part is removed here, so a failed or
# group-timeout-killed rebuild leaves the previous verified
# PS_Portal_remote_player_8.0.0_stock_full.zip untouched at its canonical name.
rm -f PS_Portal_remote_player_8.0.0_stock_full.zip.part
# Group timeout: the payload runs in its own session/process group
# under a watchdog, because plain `timeout` signals only the direct
# child and a timed-out run could leave spawned helpers running
# orphaned. The watchdog is itself detached into its own session
# (setsid), so the deadline is still enforced even if this script's
# shell is killed. On timeout the watchdog kills the whole group
# (TERM, then KILL after a 10 s grace) and this step exits 124,
# like GNU timeout.
_gt_timeout_flag="$(mktemp)"
rm -f "$_gt_timeout_flag"
setsid ./host/qhen_ota_build/qhen_ota_build --stock --unpatched \
    -i PS_Portal_remote_player_8.0.0.zip \
    -o PS_Portal_remote_player_8.0.0_stock_full.zip.part &
_gt_pid=$!
setsid bash -s "$_gt_pid" "$_gt_timeout_flag" 3600 <<'WDEOF' &
_wd_pid="$1"
_wd_flag="$2"
_wd_sleep=""
trap '[ -n "$_wd_sleep" ] && kill "$_wd_sleep" 2>/dev/null; exit 0' TERM
sleep "$3" &
_wd_sleep=$!
wait "$_wd_sleep" 2>/dev/null || true
if kill -0 "$_wd_pid" 2>/dev/null; then
  : > "$_wd_flag"
  kill -TERM -"$_wd_pid" 2>/dev/null || true
  _wd_i=0
  while kill -0 -"$_wd_pid" 2>/dev/null && [ "$_wd_i" -lt 100 ]; do
    sleep 0.1
    _wd_i=$((_wd_i + 1))
  done
  kill -KILL -"$_wd_pid" 2>/dev/null || true
fi
WDEOF
_gt_watchdog=$!
_gt_rc=0
wait "$_gt_pid" || _gt_rc=$?
kill "$_gt_watchdog" 2>/dev/null || true
wait "$_gt_watchdog" 2>/dev/null || true
if [ -e "$_gt_timeout_flag" ]; then
  _gt_rc=124
fi
rm -f "$_gt_timeout_flag"
[ "$_gt_rc" -eq 0 ] || exit "$_gt_rc"
[ -s PS_Portal_remote_player_8.0.0_stock_full.zip.part ] || { echo "ERROR: build output PS_Portal_remote_player_8.0.0_stock_full.zip.part is missing or empty; the build did not produce a valid output" >&2; exit 1; }
timeout 3600 python3 -c "import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('PS_Portal_remote_player_8.0.0_stock_full.zip.part') else 1)" || { echo "ERROR: build output PS_Portal_remote_player_8.0.0_stock_full.zip.part is not a valid zip file; the build output is not verified" >&2; exit 1; }
timeout 3600 python3 -c "import zipfile,sys; sys.exit(0 if zipfile.ZipFile('PS_Portal_remote_player_8.0.0_stock_full.zip.part').testzip() is None else 1)" || { echo "ERROR: build output PS_Portal_remote_player_8.0.0_stock_full.zip.part fails the zip CRC test (a member is corrupted); the build output is not verified" >&2; exit 1; }
# The .part output is verified; only now rename it over the
# canonical name, replacing the previous verified output.
mv PS_Portal_remote_player_8.0.0_stock_full.zip.part PS_Portal_remote_player_8.0.0_stock_full.zip
ls -la PS_Portal_remote_player_8.0.0_stock_full.zip
echo "STOCK_FULL_DONE"
