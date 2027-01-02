#!/usr/bin/env bash
# mitmproxy 12.3.1+ (with --emudhra) is required by qhen_serve. Run as root.
set -euo pipefail
# Fast path only for a complete install: all three binaries must be
# present and executable in /usr/bin, and EACH of the three must pass
# its own version probe (12.3+) in addition to mitmdump's --emudhra
# probe. Checking mitmdump alone would declare success after a
# partial or mixed-generation install (mitmdump moved into place but
# mitmproxy/mitmweb moves failed, the run was killed, or the other
# two are an older generation), so any missing or stale binary falls
# through to the full install path below, which re-stages and
# installs all three.
if [ -x /usr/bin/mitmdump ] && [ -x /usr/bin/mitmproxy ] && [ -x /usr/bin/mitmweb ]; then
  VER="$(timeout 120 /usr/bin/mitmdump --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
  VER_PROXY="$(timeout 60 /usr/bin/mitmproxy --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
  VER_WEB="$(timeout 60 /usr/bin/mitmweb --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
  HELP="$(timeout 120 /usr/bin/mitmdump --help 2>&1 || true)"
  if [ -n "$VER" ] \
     && [ -n "$VER_PROXY" ] \
     && [ -n "$VER_WEB" ] \
     && [ "$(printf '%s\n12.3\n' "$VER" | sort -V | head -1)" = "12.3" ] \
     && [ "$(printf '%s\n12.3\n' "$VER_PROXY" | sort -V | head -1)" = "12.3" ] \
     && [ "$(printf '%s\n12.3\n' "$VER_WEB" | sort -V | head -1)" = "12.3" ] \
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
trap 'rm -rf "$MITM_TMPDIR" || true' EXIT
timeout 3660 curl -fsSL --max-time 3600 https://downloads.mitmproxy.org/12.3.1/mitmproxy-12.3.1-linux-x86_64.tar.gz \
    -o "$MITM_TMPDIR/mitmproxy.tar.gz"
echo "f7b4237f5702f6cd21357fe6e4680a7e905f8f9b816b872230d018ea696c34d5  $MITM_TMPDIR/mitmproxy.tar.gz" \
    | timeout 600 sha256sum -c - || { echo "ERROR: checksum verification of the downloaded mitmproxy archive failed or timed out" >&2; exit 1; }
timeout 600 tar -tzf "$MITM_TMPDIR/mitmproxy.tar.gz" > /dev/null
# Extract to a staging directory first, never directly over the
# canonical binaries in /usr/bin: an extraction interrupted partway
# (the previous behaviour) left truncated binaries behind at the
# canonical paths. The staged mitmdump must actually run and meet
# the same requirement as the fast path (version probe 12.3+ and
# --emudhra in --help, both on the STAGED binary) before anything
# is moved into /usr/bin;
# only then are the staged binaries moved into place. The full
# post-install verification below still runs afterwards and still
# decides loudly.
MITM_STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$MITM_TMPDIR" "$MITM_STAGE_DIR" || true' EXIT
timeout 600 tar -xzf "$MITM_TMPDIR/mitmproxy.tar.gz" -C "$MITM_STAGE_DIR" \
    || { echo "ERROR: extracting the mitmproxy archive to the staging directory $MITM_STAGE_DIR failed or timed out; nothing was installed into /usr/bin" >&2; exit 1; }
if [ ! -x "$MITM_STAGE_DIR/mitmdump" ]; then
  echo "ERROR: the staged mitmproxy archive does not contain an executable mitmdump (staged at $MITM_STAGE_DIR/mitmdump); nothing was installed into /usr/bin" >&2
  exit 1
fi
STAGED_VER="$(timeout 120 "$MITM_STAGE_DIR/mitmdump" --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
STAGED_HELP="$(timeout 120 "$MITM_STAGE_DIR/mitmdump" --help 2>&1 || true)"
if [ -z "$STAGED_VER" ] \
   || [ "$(printf '%s\n12.3\n' "$STAGED_VER" | sort -V | head -1)" != "12.3" ] \
   || case "$STAGED_HELP" in *emudhra*) false;; *) true;; esac; then
  echo "ERROR: the staged mitmdump at $MITM_STAGE_DIR/mitmdump does not run or does not meet the requirement (12.3+ with --emudhra, reported ${STAGED_VER:-unknown}); nothing was installed into /usr/bin" >&2
  exit 1
fi
STAGED_VER_PROXY="$(timeout 60 "$MITM_STAGE_DIR/mitmproxy" --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
if [ -z "$STAGED_VER_PROXY" ] \
   || [ "$(printf '%s\n12.3\n' "$STAGED_VER_PROXY" | sort -V | head -1)" != "12.3" ]; then
  echo "ERROR: the staged mitmproxy at $MITM_STAGE_DIR/mitmproxy does not run or does not meet the requirement (12.3+, reported ${STAGED_VER_PROXY:-unknown}); nothing was installed into /usr/bin" >&2
  exit 1
fi
STAGED_VER_WEB="$(timeout 60 "$MITM_STAGE_DIR/mitmweb" --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
if [ -z "$STAGED_VER_WEB" ] \
   || [ "$(printf '%s\n12.3\n' "$STAGED_VER_WEB" | sort -V | head -1)" != "12.3" ]; then
  echo "ERROR: the staged mitmweb at $MITM_STAGE_DIR/mitmweb does not run or does not meet the requirement (12.3+, reported ${STAGED_VER_WEB:-unknown}); nothing was installed into /usr/bin" >&2
  exit 1
fi
echo "PREREQ: staged mitmdump $STAGED_VER verified in $MITM_STAGE_DIR; installing the staged binaries into /usr/bin"
for _bin in mitmdump mitmproxy mitmweb; do
  if [ ! -e "$MITM_STAGE_DIR/$_bin" ]; then
    echo "ERROR: the staged mitmproxy archive does not contain $_bin (staged at $MITM_STAGE_DIR/$_bin); nothing was installed into /usr/bin" >&2
    exit 1
  fi
done
# Back up the currently installed binaries BEFORE replacing any of
# them, so a failure partway through the install loop can roll back
# to the previous install instead of leaving a mixed-generation mix
# of new and old binaries in /usr/bin. The backup lives inside the
# existing temp area and is removed by the EXIT trap with it.
MITM_BACKUP_DIR="$MITM_TMPDIR/backup"
mkdir -p "$MITM_BACKUP_DIR" \
    || { echo "ERROR: creating the backup directory $MITM_BACKUP_DIR for the currently installed mitmproxy binaries failed; nothing was installed into /usr/bin" >&2; exit 1; }
for _bin in mitmdump mitmproxy mitmweb; do
  if [ -e "/usr/bin/$_bin" ]; then
    timeout 300 cp -a "/usr/bin/$_bin" "$MITM_BACKUP_DIR/$_bin" \
        || { echo "ERROR: backing up the currently installed /usr/bin/$_bin to $MITM_BACKUP_DIR/$_bin failed; nothing was installed into /usr/bin" >&2; exit 1; }
  fi
done
rollback_mitm_install() {
  local _rb_failed=0
  local _rb_failed_list=""
  local _rbin _rtmp _rtmp_hash _rbak_hash
  for _rbin in mitmdump mitmproxy mitmweb; do
    if [ -e "$MITM_BACKUP_DIR/$_rbin" ]; then
      # Restore via a temporary name in the SAME directory and rename
      # it over the canonical name only after the copy verifies, so a
      # failed or truncated copy can never become (or delete) the
      # canonical binary: the rename is atomic on the same
      # filesystem, and a failed copy/verification removes only the
      # temporary file, never /usr/bin/$_rbin.
      _rtmp="/usr/bin/.${_rbin}.rollback.$$"
      if ! timeout 300 cp -a "$MITM_BACKUP_DIR/$_rbin" "$_rtmp"; then
        echo "ERROR: rollback FAILED for $_rbin: copying the backup $MITM_BACKUP_DIR/$_rbin to the temporary file $_rtmp failed or timed out; /usr/bin/$_rbin was left in place" >&2
        timeout 60 rm -f "$_rtmp" || true
        _rb_failed=1
        _rb_failed_list="$_rb_failed_list $_rbin"
        continue
      fi
      # The backup holds the PREVIOUS install, which may predate
      # 12.3 (a previous install below 12.3 is exactly the case that
      # falls through the fast path into this install path), so the
      # >=12.3 floor used for the NEW install must NOT be applied
      # here: the correct restore criterion is that the copy IS the
      # backup's content in runnable form - non-empty, executable,
      # and SHA-256 identical to the backup file.
      _rtmp_hash="$(timeout 120 sha256sum "$_rtmp" 2>/dev/null | awk '{print $1}' || true)"
      _rbak_hash="$(timeout 120 sha256sum "$MITM_BACKUP_DIR/$_rbin" 2>/dev/null | awk '{print $1}' || true)"
      if [ ! -s "$_rtmp" ] \
         || [ ! -x "$_rtmp" ] \
         || [ -z "$_rtmp_hash" ] \
         || [ -z "$_rbak_hash" ] \
         || [ "$_rtmp_hash" != "$_rbak_hash" ]; then
        echo "ERROR: rollback FAILED for $_rbin: the restored copy at $_rtmp did not verify (non-empty, executable, SHA-256 equal to the backup $MITM_BACKUP_DIR/$_rbin; copy sha256: ${_rtmp_hash:-unavailable}, backup sha256: ${_rbak_hash:-unavailable}); /usr/bin/$_rbin was left in place" >&2
        timeout 60 rm -f "$_rtmp" || true
        _rb_failed=1
        _rb_failed_list="$_rb_failed_list $_rbin"
        continue
      fi
      if ! timeout 60 mv "$_rtmp" "/usr/bin/$_rbin"; then
        echo "ERROR: rollback FAILED for $_rbin: renaming the verified temporary file $_rtmp over /usr/bin/$_rbin failed or timed out; /usr/bin/$_rbin was left in place" >&2
        timeout 60 rm -f "$_rtmp" || true
        _rb_failed=1
        _rb_failed_list="$_rb_failed_list $_rbin"
        continue
      fi
    else
      # No backup exists for this binary, so the previous state was
      # its absence; removing the newly installed binary restores
      # that absence.
      if ! timeout 300 rm -f "/usr/bin/$_rbin"; then
        echo "ERROR: rollback FAILED for $_rbin: removing /usr/bin/$_rbin (which has no backup to restore) failed or timed out" >&2
        _rb_failed=1
        _rb_failed_list="$_rb_failed_list $_rbin"
      fi
    fi
  done
  if [ "$_rb_failed" -ne 0 ]; then
    echo "ERROR: rollback FAILED: the previous install was NOT fully restored (failed for:${_rb_failed_list})" >&2
    return 1
  fi
  return 0
}
for _bin in mitmdump mitmproxy mitmweb; do
  if [ -e "$MITM_STAGE_DIR/$_bin" ]; then
    timeout 600 mv "$MITM_STAGE_DIR/$_bin" "/usr/bin/$_bin" \
        || { _rb_ok=1; rollback_mitm_install || _rb_ok=0; if [ "$_rb_ok" -eq 1 ]; then echo "ERROR: installing the staged $_bin into /usr/bin failed or timed out; the previous install was restored from $MITM_BACKUP_DIR" >&2; else echo "ERROR: installing the staged $_bin into /usr/bin failed or timed out; rollback FAILED and the previous install was NOT restored (see the rollback errors above)" >&2; fi; exit 1; }
  else
    _rb_ok=1
    rollback_mitm_install || _rb_ok=0
    if [ "$_rb_ok" -eq 1 ]; then
      echo "ERROR: the staged mitmproxy archive does not contain $_bin (staged at $MITM_STAGE_DIR/$_bin); the install is incomplete and the previous install was restored from $MITM_BACKUP_DIR" >&2
    else
      echo "ERROR: the staged mitmproxy archive does not contain $_bin (staged at $MITM_STAGE_DIR/$_bin); the install is incomplete; rollback FAILED and the previous install was NOT restored (see the rollback errors above)" >&2
    fi
    exit 1
  fi
done
# The staged binaries are already installed into /usr/bin at this
# point, so removing the (now empty) staging directory must not
# decide this step's verdict: a failed cleanup only leaves a temp
# directory behind. Warn and continue to the verification probes
# below (the EXIT trap retries the same removal, also non-fatally).
timeout 300 rm -rf "$MITM_STAGE_DIR" || echo "WARN: could not remove the mitmproxy staging directory $MITM_STAGE_DIR after the install; the installed binaries are unaffected and verification continues" >&2
rm -f "$MITM_TMPDIR/mitmproxy.tar.gz"
timeout 120 /usr/bin/mitmdump --version || true
VER="$(timeout 120 /usr/bin/mitmdump --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
VER_PROXY="$(timeout 60 /usr/bin/mitmproxy --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
VER_WEB="$(timeout 60 /usr/bin/mitmweb --version 2>/dev/null | awk '/^Mitmproxy:/ {print $2; exit}' || true)"
HELP="$(timeout 120 /usr/bin/mitmdump --help 2>&1 || true)"
if [ -z "$VER" ] \
   || [ "$(printf '%s\n12.3\n' "$VER" | sort -V | head -1)" != "12.3" ] \
   || [ -z "$VER_PROXY" ] \
   || [ "$(printf '%s\n12.3\n' "$VER_PROXY" | sort -V | head -1)" != "12.3" ] \
   || [ -z "$VER_WEB" ] \
   || [ "$(printf '%s\n12.3\n' "$VER_WEB" | sort -V | head -1)" != "12.3" ] \
   || case "$HELP" in *emudhra*) false;; *) true;; esac; then
  _rb_ok=1
  rollback_mitm_install || _rb_ok=0
  if [ "$_rb_ok" -eq 1 ]; then
    echo "ERROR: the installed mitmproxy (${VER:-unknown}) does not meet the requirement (12.3+ with --emudhra); the previous install was restored from $MITM_BACKUP_DIR" >&2
  else
    echo "ERROR: the installed mitmproxy (${VER:-unknown}) does not meet the requirement (12.3+ with --emudhra); rollback FAILED and the previous install was NOT restored (see the rollback errors above)" >&2
  fi
  exit 1
fi
for _bin in mitmdump mitmproxy mitmweb; do
  if [ ! -x "/usr/bin/$_bin" ]; then
    _rb_ok=1
    rollback_mitm_install || _rb_ok=0
    if [ "$_rb_ok" -eq 1 ]; then
      echo "ERROR: the installed $_bin is missing or not executable at /usr/bin/$_bin; the install is incomplete and the previous install was restored from $MITM_BACKUP_DIR" >&2
    else
      echo "ERROR: the installed $_bin is missing or not executable at /usr/bin/$_bin; the install is incomplete; rollback FAILED and the previous install was NOT restored (see the rollback errors above)" >&2
    fi
    exit 1
  fi
done
echo "MITMPROXY_DONE"
