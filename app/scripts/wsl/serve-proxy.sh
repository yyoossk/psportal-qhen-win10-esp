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
echo "SERVE: proxy mode on port 8080, log: $LOG"
./Q-HEN/host/qhen_serve/qhen_serve --proxy \
    --web-dir psportal-6.0.0-root/build/www_fw73 2>&1 | tee "$LOG"
