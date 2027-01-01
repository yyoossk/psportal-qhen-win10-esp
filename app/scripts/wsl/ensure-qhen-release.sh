#!/usr/bin/env bash
# Ensure the official Q-HEN release binaries are installed.
#
# Downloads the official Q-HEN release archive (tag "latest",
# TheOfficialFloW/Q-HEN) from GitHub, verifies it with the publisher's
# checksum file (Q-HEN.zip.sha256), extracts it, and installs the
# prebuilt binaries into the layout the bundled scripts use:
#   $HOME/Q-HEN/host/qhen_serve/qhen_serve
#   $HOME/Q-HEN/host/qhen_ota_build/qhen_ota_build
#   $HOME/Q-HEN/host/qhen_validate/qhen_validate
#   $HOME/Q-HEN/android/qhen_pup_decrypt/qhen_pup_decrypt
#   $HOME/Q-HEN/android/qhen_unlock/qhen_unlock
# (the extracted tree is also kept at $HOME/Q-HEN/build/host and
#  $HOME/Q-HEN/build/android, exactly as in the archive).
# Idempotent: when the same release is already installed, this exits 0
# immediately without downloading anything.
#
# Every download carries a --max-time: the app streams this script's
# output with no timeout of its own, so a stalled transfer must fail
# here instead of hanging the step forever.
#
# NOTE (2027-01-01): the publisher renamed the archive from
# qhen-build.tar.gz to Q-HEN.zip; this script uses the current name.
set -euo pipefail

REL_TAG="latest"
BASE_URL="https://github.com/TheOfficialFloW/Q-HEN/releases/download/${REL_TAG}"
ARCHIVE="Q-HEN.zip"
DL_DIR="$HOME/.qhen-release"
MARKER="$DL_DIR/installed.sha256"

for c in curl unzip sha256sum; do
  if ! command -v "$c" >/dev/null 2>&1; then
    echo "ERROR: required tool not found: $c (run the prerequisites step first)" >&2
    exit 1
  fi
done

mkdir -p "$DL_DIR"
cd "$DL_DIR"

# Already installed? "Installed" must mean the CURRENT release:
# compare the marker against the publisher's live checksum file.
# A marker and binaries alone prove nothing about freshness -
# the "latest" release is rebuilt upstream without notice.
if [ -s "$MARKER" ] \
   && [ -d "$HOME/Q-HEN/build" ] \
   && [ -x "$HOME/Q-HEN/host/qhen_serve/qhen_serve" ] \
   && [ -x "$HOME/Q-HEN/host/qhen_ota_build/qhen_ota_build" ] \
   && [ -x "$HOME/Q-HEN/host/qhen_validate/qhen_validate" ] \
   && [ -x "$HOME/Q-HEN/android/qhen_unlock/qhen_unlock" ] \
   && [ -x "$HOME/Q-HEN/android/qhen_pup_decrypt/qhen_pup_decrypt" ] \
   && [ -x "$HOME/Q-HEN/android/qhen_init" ] \
   && [ -x "$HOME/Q-HEN/android/qhen_unlock_init" ]; then
  if timeout 60 "$HOME/Q-HEN/host/qhen_serve/qhen_serve" --help >/dev/null 2>&1; then
    if timeout 900 curl -fsSL --retry 2 --max-time 120 \
         -o "${ARCHIVE}.sha256.probe" \
         "${BASE_URL}/${ARCHIVE}.sha256" 2>/dev/null; then
      REMOTE_SHA="$(awk '{print $1}' "${ARCHIVE}.sha256.probe")"
      _marker_sha="$(tr -d '[:space:]' < "$MARKER")"
      if [ "$REMOTE_SHA" = "$_marker_sha" ]; then
        if ! [[ "$_marker_sha" =~ ^[0-9a-f]{64}$ ]]; then
          echo "ERROR: installed release marker $MARKER does not contain a valid sha256 (expected 64 lowercase hex characters, got: ${_marker_sha:-empty}); the existing install cannot be verified" >&2
          exit 1
        fi
        echo "RELEASE_OK: Q-HEN release already installed (archive sha256: $_marker_sha)"
        exit 0
      fi
      echo "RELEASE: a newer Q-HEN release is available; updating"
    else
      _marker_sha="$(tr -d '[:space:]' < "$MARKER")"
      if ! [[ "$_marker_sha" =~ ^[0-9a-f]{64}$ ]]; then
        echo "ERROR: installed release marker $MARKER does not contain a valid sha256 (expected 64 lowercase hex characters, got: ${_marker_sha:-empty}); the existing install cannot be verified" >&2
        exit 1
      fi
      echo "RELEASE_OK: Q-HEN release already installed (archive sha256: $_marker_sha; freshness not checked, the checksum probe could not be downloaded)"
      exit 0
    fi
  fi
fi

# Defer the update while a qhen_serve session is live: this script is a
# pre-step of the decrypt/stock/update/stage/unlock flows, but the server
# started at proxy setup must stay up until the GSI is installed. Killing
# it here, or replacing the tree under it, would break that session.
# So when a server is running and an update would replace the tree, do
# NOT stop it and do NOT replace anything: verify the EXISTING install is
# complete (same payload + build dir + --help gate as the
# already-installed check) and keep using it; the update is picked up by
# a later run with no server running. If the existing install is not
# complete, fail loudly.
# This check runs BEFORE the archive download: a download failure must
# not fail the caller's step when a complete install and a live serve
# session already exist. The deferred RELEASE_OK must also carry a real
# checksum: the installed marker file has to hold a valid sha256
# (64 lowercase hex characters), or
# the install is unverifiable and this fails loudly instead of
# defer-reporting it with an "unknown" sha.
if pgrep -x qhen_serve >/dev/null 2>&1; then
  echo "RELEASE_DEFERRED: qhen_serve is running, so the Q-HEN release update is deferred because the server is running; the running server is not stopped and the installed tree is not replaced"
  _existing_complete=1
  for _f in "$HOME/Q-HEN/host/qhen_serve/qhen_serve" \
            "$HOME/Q-HEN/host/qhen_ota_build/qhen_ota_build" \
            "$HOME/Q-HEN/host/qhen_validate/qhen_validate" \
            "$HOME/Q-HEN/android/qhen_unlock/qhen_unlock" \
            "$HOME/Q-HEN/android/qhen_pup_decrypt/qhen_pup_decrypt" \
            "$HOME/Q-HEN/android/qhen_init" \
            "$HOME/Q-HEN/android/qhen_unlock_init"; do
    if [ ! -x "$_f" ]; then
      _existing_complete=0
      echo "ERROR: qhen_serve is running and a release update is pending, but the existing install is incomplete (missing or not executable: $_f); stop the server and run this step again" >&2
    fi
  done
  if [ ! -d "$HOME/Q-HEN/build" ]; then
    _existing_complete=0
    echo "ERROR: qhen_serve is running and a release update is pending, but the existing install is incomplete (missing directory: $HOME/Q-HEN/build); stop the server and run this step again" >&2
  fi
  if [ "$_existing_complete" -eq 1 ] \
     && ! timeout 60 "$HOME/Q-HEN/host/qhen_serve/qhen_serve" --help >/dev/null 2>&1; then
    _existing_complete=0
    echo "ERROR: qhen_serve is running and a release update is pending, but the existing qhen_serve does not run (--help failed); stop the server and run this step again" >&2
  fi
  if [ "$_existing_complete" -ne 1 ]; then
    exit 1
  fi
  if [ ! -s "$MARKER" ]; then
    echo "ERROR: qhen_serve is running and a release update is pending, but the installed release marker $MARKER is missing or empty, so the existing install cannot be verified; stop the server and run this step again" >&2
    exit 1
  fi
  _installed_sha="$(tr -d '[:space:]' < "$MARKER")"
  if ! [[ "$_installed_sha" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: qhen_serve is running and a release update is pending, but the installed release marker $MARKER does not contain a valid sha256 (expected 64 lowercase hex characters, got: ${_installed_sha:-empty}), so the existing install cannot be verified; stop the server and run this step again" >&2
    exit 1
  fi
  echo "RELEASE_OK: Q-HEN release already installed and verified complete (archive sha256: $_installed_sha); update deferred because qhen_serve is running"
  exit 0
fi

echo "RELEASE: downloading ${BASE_URL}/${ARCHIVE}"
timeout 7800 curl -fSL --retry 3 --max-time 1800 -o "$ARCHIVE" "${BASE_URL}/${ARCHIVE}"
timeout 1500 curl -fSL --retry 3 --max-time 300 -o "${ARCHIVE}.sha256" "${BASE_URL}/${ARCHIVE}.sha256"

echo "RELEASE: verifying checksum with the publisher's .sha256 file"
timeout 600 sha256sum -c "${ARCHIVE}.sha256" || { echo "ERROR: checksum verification of $ARCHIVE failed or timed out" >&2; exit 1; }
ARCHIVE_SHA="$(timeout 600 sha256sum "$ARCHIVE" | awk '{print $1}')" || { echo "ERROR: computing the sha256 of $ARCHIVE failed or timed out" >&2; exit 1; }
if ! [[ "$ARCHIVE_SHA" =~ ^[0-9a-f]{64}$ ]]; then
  echo "ERROR: computed sha256 of $ARCHIVE is not a valid sha256 (expected 64 lowercase hex characters, got: ${ARCHIVE_SHA:-empty}); the release cannot be verified" >&2
  exit 1
fi
echo "RELEASE: archive sha256: $ARCHIVE_SHA"

timeout 1800 rm -rf extract || { echo "ERROR: install step failed or timed out: rm -rf extract" >&2; exit 1; }
mkdir extract
timeout 600 unzip -q "$ARCHIVE" -d extract

# The archive must contain exactly the published layout.
for f in build/host/qhen_serve build/host/qhen_ota_build \
         build/host/qhen_validate \
         build/android/qhen_init build/android/qhen_pup_decrypt \
         build/android/qhen_unlock build/android/qhen_unlock_init; do
  if [ ! -f "extract/$f" ]; then
    echo "ERROR: release archive is missing expected file: $f" >&2
    exit 1
  fi
done

# Stop a still-running qhen_serve before replacing the installed tree:
# copying over a running binary fails with "Text file busy" under set -e
# and can leave a mixed-generation install with no marker written, so
# every retry would fail identically.
# NOTE: after the defer check above, a server that was already running
# has exited 0, so this block only fires for a race (a server started
# between the check above and here). It is kept for that race, with a
# SIGKILL escalation after the TERM wait.
if pgrep -x qhen_serve >/dev/null 2>&1; then
  echo "RELEASE: stopping a running qhen_serve before replacing the installed tree"
  pkill -x qhen_serve 2>/dev/null || true
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    pgrep -x qhen_serve >/dev/null 2>&1 || break
    sleep 1
  done
  if pgrep -x qhen_serve >/dev/null 2>&1; then
    echo "RELEASE: qhen_serve did not stop after SIGTERM; escalating to SIGKILL"
    pkill -9 -x qhen_serve 2>/dev/null || true
    for _i in 1 2 3 4 5; do
      pgrep -x qhen_serve >/dev/null 2>&1 || break
      sleep 1
    done
  fi
  if pgrep -x qhen_serve >/dev/null 2>&1; then
    echo "ERROR: qhen_serve is still running and could not be stopped; stop it and run this step again" >&2
    exit 1
  fi
fi

# Install: keep the archive layout under $HOME/Q-HEN/build, and copy the
# binaries into the per-tool directories the bundled scripts reference.
mkdir -p "$HOME/Q-HEN"
timeout 1800 rm -rf "$HOME/Q-HEN/build" || { echo "ERROR: install step failed or timed out: rm -rf $HOME/Q-HEN/build" >&2; exit 1; }
timeout 1800 cp -r extract/build "$HOME/Q-HEN/" || { echo "ERROR: install step failed or timed out: cp -r extract/build $HOME/Q-HEN/" >&2; exit 1; }
for name in qhen_serve qhen_ota_build qhen_validate; do
  mkdir -p "$HOME/Q-HEN/host/$name"
  timeout 1800 cp "extract/build/host/$name" "$HOME/Q-HEN/host/$name/$name" || { echo "ERROR: install step failed or timed out: cp extract/build/host/$name" >&2; exit 1; }
done
for name in qhen_pup_decrypt qhen_unlock; do
  mkdir -p "$HOME/Q-HEN/android/$name"
  timeout 1800 cp "extract/build/android/$name" "$HOME/Q-HEN/android/$name/$name" || { echo "ERROR: install step failed or timed out: cp extract/build/android/$name" >&2; exit 1; }
done
# Extra Android binaries from the archive, kept beside the others.
timeout 1800 cp extract/build/android/qhen_init "$HOME/Q-HEN/android/qhen_init" || { echo "ERROR: install step failed or timed out: cp extract/build/android/qhen_init" >&2; exit 1; }
timeout 1800 cp extract/build/android/qhen_unlock_init "$HOME/Q-HEN/android/qhen_unlock_init" || { echo "ERROR: install step failed or timed out: cp extract/build/android/qhen_unlock_init" >&2; exit 1; }
timeout 1800 chmod +x "$HOME/Q-HEN/build/host/"* "$HOME/Q-HEN/build/android/"* \
         "$HOME/Q-HEN/host/qhen_serve/qhen_serve" \
         "$HOME/Q-HEN/host/qhen_ota_build/qhen_ota_build" \
         "$HOME/Q-HEN/host/qhen_validate/qhen_validate" \
         "$HOME/Q-HEN/android/qhen_pup_decrypt/qhen_pup_decrypt" \
         "$HOME/Q-HEN/android/qhen_unlock/qhen_unlock" \
         "$HOME/Q-HEN/android/qhen_init" \
         "$HOME/Q-HEN/android/qhen_unlock_init" || { echo "ERROR: install step failed or timed out: chmod +x" >&2; exit 1; }

# Sanity check: the host binary must actually run on this machine.
timeout 60 "$HOME/Q-HEN/host/qhen_serve/qhen_serve" --help >/dev/null || { echo "ERROR: installed qhen_serve does not run on this machine" >&2; exit 1; }

printf '%s\n' "$ARCHIVE_SHA" > "$MARKER"
echo "RELEASE_OK: Q-HEN release binaries installed (archive sha256: $ARCHIVE_SHA)"
