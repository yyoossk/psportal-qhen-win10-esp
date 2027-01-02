#!/usr/bin/env bash
# Run qhen_serve in HTTP proxy mode (the unified networking method of
# this app: NAT + Windows port forwarding, on Windows 10 and 11 alike;
# mirrored networking is NOT used). The Portal is pointed at this PC's
# proxy on port 8080. Output is mirrored to ~/qhen-serve.log, which the
# app reads back for the firmware-version decision (update step) and
# the SHELL_OK check (root step). Keep it running from before the
# Portal proxy setup until the GSI is installed.
set -uo pipefail
cd "$HOME"
LOG="$HOME/qhen-serve.log"
# A leftover qhen_serve from an earlier session must not be
# the process that ends up answering (or writing the log):
# the app's start check polls for any qhen_serve process.
pkill -x qhen_serve 2>/dev/null || true
for _i in 1 2 3 4 5; do
  pgrep -x qhen_serve >/dev/null 2>&1 || break
  sleep 1
done
pkill -9 -x qhen_serve 2>/dev/null || true
sleep 1
# SIGKILL was sent, but the old server must be verified dead before
# the new session marker is written: a survivor would keep answering
# on port 8080 and writing the log, and this session's verdicts would
# be read from the wrong process.
for _i in 1 2 3 4 5; do
  pgrep -x qhen_serve >/dev/null 2>&1 || break
  sleep 1
done
if pgrep -x qhen_serve >/dev/null 2>&1; then
  echo "ERROR: a previous qhen_serve process is still running and could not be stopped; stop it and run this step again" >&2
  exit 1
fi
# The serve binary and its web directory must be known to exist
# BEFORE the session marker below truncates the previous log: if
# either is missing, fail here and leave the old log untouched, so
# the record of the last working session is not destroyed by a
# session that can never start.
if [ ! -x "./Q-HEN/host/qhen_serve/qhen_serve" ]; then
  echo "ERROR: qhen_serve binary is missing or not executable: $HOME/Q-HEN/host/qhen_serve/qhen_serve; the previous serve log was left unchanged" >&2
  exit 1
fi
if [ ! -d "psportal-6.0.0-root/build/www_fw73" ]; then
  echo "ERROR: qhen_serve web directory is missing: $HOME/psportal-6.0.0-root/build/www_fw73; the previous serve log was left unchanged" >&2
  exit 1
fi
echo "SERVE: proxy mode on port 8080, log: $LOG"
# The session marker opens the log; the app judges only the
# lines of the latest session, so an old SHELL_OK or PUP line
# can never pass a later check.
# Round 27: the marker write itself is checked - the
# script has no set -e, so a failed tee was passed
# over and the server launched anyway; the app then
# polled its full verification window for a session
# epoch that was never written while the server ran
# on. A marker that cannot be written now fails the
# launch before the server starts.
if ! echo "SERVE_SESSION $(date +%s)" | tee "$LOG"; then
  echo "ERROR: could not write the serve session marker to the log: $LOG" >&2
  exit 1
fi
./Q-HEN/host/qhen_serve/qhen_serve --proxy \
    --web-dir psportal-6.0.0-root/build/www_fw73 2>&1 | tee -a "$LOG"
