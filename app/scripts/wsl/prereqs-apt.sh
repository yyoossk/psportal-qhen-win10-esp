#!/usr/bin/env bash
# Q-HEN host prerequisites (run as root) - matches the Q-HEN README
# "System Packages" list. Idempotent (apt skips what is installed).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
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
setsid apt-get update -o DPkg::Lock::Timeout=600 &
_gt_pid=$!
setsid bash -s "$_gt_pid" "$_gt_timeout_flag" 1800 <<'WDEOF' &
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
setsid apt-get install -y -o APT::Status-Fd=1 -o DPkg::Lock::Timeout=600 --no-install-recommends \
    build-essential git curl unzip xz-utils python3 ca-certificates \
    clang llvm lld make e2fsprogs util-linux default-jdk-headless adb \
    network-manager dnsmasq-base iptables iw &
_gt_pid=$!
setsid bash -s "$_gt_pid" "$_gt_timeout_flag" 1800 <<'WDEOF' &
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
timeout 600 apt-get clean
echo "APT_DONE"
