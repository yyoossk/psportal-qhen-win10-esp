#!/usr/bin/env bash
# mitmproxy 12.3.1+ (with --emudhra) is required by qhen_serve. Run as root.
set -euo pipefail
# Fast path only for a complete install: all three binaries must be
# present and executable in /usr/bin. Checking mitmdump alone would
# declare success after a partial install (mitmdump moved into place
# but mitmproxy/mitmweb moves failed or the run was killed), so any
# missing binary falls through to the full install path below, which
# re-stages and installs all three.
if [ -x /usr/bin/mitmdump ] && [ -x /usr/bin/mitmproxy ] && [ -x /usr/bin/mitmweb ]; then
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
# Extract to a staging directory first, never directly over the
# canonical binaries in /usr/bin: an extraction interrupted partway
# (the previous behaviour) left truncated binaries behind at the
# canonical paths. The staged mitmdump must actually run (version
# probe on the STAGED binary) before anything is moved into /usr/bin;
# only then are the staged binaries moved into place. The full
# post-install verification below still runs afterwards and still
# decides loudly.
MITM_STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$MITM_TMPDIR" "$MITM_STAGE_DIR"' EXIT
timeout 600 tar -xzf "$MITM_TMPDIR/mitmproxy.tar.gz" -C "$MITM_STAGE_DIR" \
    || { echo "ERROR: extracting the mitmproxy archive to the staging directory $MITM_STAGE_DIR failed or timed out; nothing was installed into /usr/bin" >&2; exit 1; }
if [ ! -x "$MITM_STAGE_DIR/mitmdump" ]; then
  echo "ERROR: the staged mitmproxy archive does not contain an executable mitmdump (staged at $MITM_STAGE_DIR/mitmdump); nothing was installed into /usr/bin" >&2
  exit 1
fi
STAGED_VER="$(timeout 120 "$MITM_STAGE_DIR/mitmdump" --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
if [ -z "$STAGED_VER" ]; then
  echo "ERROR: the staged mitmdump at $MITM_STAGE_DIR/mitmdump does not run (version probe failed); nothing was installed into /usr/bin" >&2
  exit 1
fi
echo "PREREQ: staged mitmdump $STAGED_VER verified in $MITM_STAGE_DIR; installing the staged binaries into /usr/bin"
for _bin in mitmdump mitmproxy mitmweb; do
  if [ ! -e "$MITM_STAGE_DIR/$_bin" ]; then
    echo "ERROR: the staged mitmproxy archive does not contain $_bin (staged at $MITM_STAGE_DIR/$_bin); nothing was installed into /usr/bin" >&2
    exit 1
  fi
done
for _bin in mitmdump mitmproxy mitmweb; do
  if [ -e "$MITM_STAGE_DIR/$_bin" ]; then
    timeout 600 mv "$MITM_STAGE_DIR/$_bin" "/usr/bin/$_bin" \
        || { echo "ERROR: installing the staged $_bin into /usr/bin failed or timed out" >&2; exit 1; }
  else
    echo "ERROR: the staged mitmproxy archive does not contain $_bin (staged at $MITM_STAGE_DIR/$_bin); the install is incomplete" >&2
    exit 1
  fi
done
rm -rf "$MITM_STAGE_DIR"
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
for _bin in mitmdump mitmproxy mitmweb; do
  if [ ! -x "/usr/bin/$_bin" ]; then
    echo "ERROR: the installed $_bin is missing or not executable at /usr/bin/$_bin; the install is incomplete" >&2
    exit 1
  fi
done
echo "MITMPROXY_DONE"
