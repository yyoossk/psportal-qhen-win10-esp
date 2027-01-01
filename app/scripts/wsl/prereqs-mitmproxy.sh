#!/usr/bin/env bash
# mitmproxy 12.3.1+ (with --emudhra) is required by qhen_serve. Run as root.
set -euo pipefail
if [ -x /usr/bin/mitmdump ]; then
  VER="$(timeout 120 /usr/bin/mitmdump --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
  HELP="$(timeout 120 /usr/bin/mitmdump --help 2>&1 || true)"
  if [ -n "$VER" ] \
     && [ "$(printf '%s\n12.3\n' "$VER" | sort -V | head -1)" = "12.3" ] \
     && case "$HELP" in *emudhra*) true;; *) false;; esac; then
    echo "PREREQ_OK: mitmproxy $VER already installed, skipping."
    echo "MITMPROXY_DONE"
    exit 0
  fi
  echo "PREREQ: installed mitmproxy (${VER:-unknown}) does not meet the requirement (12.3+ with --emudhra); installing the official build"
fi
# --max-time bounds the ~107 MB download: the app streams this
# script's output with no timeout of its own, so a stalled transfer
# must fail here instead of hanging the step forever. The outer
# `timeout` (3660 s) is the inner --max-time (3600 s) plus a 60 s
# margin, so the inner bound fires first and reports cleanly.
MITM_TMPDIR="$(mktemp -d)"
trap 'rm -rf "$MITM_TMPDIR"' EXIT
timeout 3660 curl -fsSL --max-time 3600 https://downloads.mitmproxy.org/12.3.1/mitmproxy-12.3.1-linux-x86_64.tar.gz \
    -o "$MITM_TMPDIR/mitmproxy.tar.gz"
echo "f7b4237f5702f6cd21357fe6e4680a7e905f8f9b816b872230d018ea696c34d5  $MITM_TMPDIR/mitmproxy.tar.gz" \
    | timeout 600 sha256sum -c - || { echo "ERROR: checksum verification of the downloaded mitmproxy archive failed or timed out" >&2; exit 1; }
timeout 600 tar -tzf "$MITM_TMPDIR/mitmproxy.tar.gz" > /dev/null
timeout 600 tar -xzf "$MITM_TMPDIR/mitmproxy.tar.gz" -C /usr/bin
rm -f "$MITM_TMPDIR/mitmproxy.tar.gz"
timeout 120 /usr/bin/mitmdump --version || true
VER="$(timeout 120 /usr/bin/mitmdump --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
HELP="$(timeout 120 /usr/bin/mitmdump --help 2>&1 || true)"
if [ -z "$VER" ] \
   || [ "$(printf '%s\n12.3\n' "$VER" | sort -V | head -1)" != "12.3" ] \
   || case "$HELP" in *emudhra*) false;; *) true;; esac; then
  echo "ERROR: the installed mitmproxy (${VER:-unknown}) does not meet the requirement (12.3+ with --emudhra)" >&2
  exit 1
fi
echo "MITMPROXY_DONE"
