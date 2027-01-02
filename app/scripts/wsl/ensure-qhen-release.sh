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

# Install: stage the replacement tree first, then swap it into place.
# The staged tree under $HOME/Q-HEN/.install-new keeps the archive
# layout (build/) plus the per-tool directories the bundled scripts
# reference (host/, android/), exactly as the live tree is laid out.
# Copying straight onto the live paths (the previous behaviour) left a
# mixed-generation tree behind when a copy failed halfway; with
# staging, a failure at any point before the swap leaves the complete
# old tree (and the old marker) untouched.
mkdir -p "$HOME/Q-HEN"
STAGE_DIR="$HOME/Q-HEN/.install-new"
OLD_DIR="$HOME/Q-HEN/.install-old"
# Base name for preserved trees: each preserved generation is kept
# under its own unique location, $PRESERVED_DIR-<YYYYMMDD-HHMMSS>
# (with a numeric suffix if that name already exists).
PRESERVED_DIR="$HOME/Q-HEN/.old-preserved"
# Prologue cleanup, under the same single timeout 1800 as before:
# remove the staging dir, but do NOT delete a preserved $OLD_DIR - a
# previous run whose rollback could not restore a component kept its
# only copy of the previous tree there "for recovery", and deleting
# it here would silently destroy that copy on the natural retry.
# Instead move it aside to a unique per-generation preserved
# location (see above) and log loudly where it went. Preserved
# trees are kept per generation and are never auto-deleted by this
# script: an earlier preserved generation is left exactly where it
# is, so a later rollback failure cannot destroy it.
timeout 1800 bash -c '
  rm -rf "$1" || exit 1
  if [ -e "$3" ]; then
    _preserved_ts="$(date +%Y%m%d-%H%M%S)"
    _preserved_dest="$2-$_preserved_ts"
    _preserved_n=1
    while [ -e "$_preserved_dest" ]; do
      _preserved_n=$((_preserved_n + 1))
      _preserved_dest="$2-$_preserved_ts-$_preserved_n"
    done
    echo "RELEASE: a previous Q-HEN tree was preserved under $3 by an earlier rollback; moving it aside to $_preserved_dest so it survives this run (preserved trees are kept per generation and are never auto-deleted by this script)" >&2
    mv "$3" "$_preserved_dest" || exit 1
    echo "RELEASE: the previous Q-HEN tree is preserved at $_preserved_dest" >&2
  fi
' _ "$STAGE_DIR" "$PRESERVED_DIR" "$OLD_DIR" || { echo "ERROR: install step failed or timed out: prologue cleanup (rm -rf $STAGE_DIR; preserving $OLD_DIR at a unique per-generation location under $PRESERVED_DIR-<YYYYMMDD-HHMMSS>)" >&2; exit 1; }
mkdir -p "$STAGE_DIR"
timeout 1800 cp -r extract/build "$STAGE_DIR/" || { echo "ERROR: install step failed or timed out: cp -r extract/build $STAGE_DIR/" >&2; exit 1; }
for name in qhen_serve qhen_ota_build qhen_validate; do
  mkdir -p "$STAGE_DIR/host/$name"
  timeout 1800 cp "extract/build/host/$name" "$STAGE_DIR/host/$name/$name" || { echo "ERROR: install step failed or timed out: cp extract/build/host/$name" >&2; exit 1; }
done
for name in qhen_pup_decrypt qhen_unlock; do
  mkdir -p "$STAGE_DIR/android/$name"
  timeout 1800 cp "extract/build/android/$name" "$STAGE_DIR/android/$name/$name" || { echo "ERROR: install step failed or timed out: cp extract/build/android/$name" >&2; exit 1; }
done
# Extra Android binaries from the archive, kept beside the others.
timeout 1800 cp extract/build/android/qhen_init "$STAGE_DIR/android/qhen_init" || { echo "ERROR: install step failed or timed out: cp extract/build/android/qhen_init" >&2; exit 1; }
timeout 1800 cp extract/build/android/qhen_unlock_init "$STAGE_DIR/android/qhen_unlock_init" || { echo "ERROR: install step failed or timed out: cp extract/build/android/qhen_unlock_init" >&2; exit 1; }
timeout 1800 chmod +x "$STAGE_DIR/build/host/"* "$STAGE_DIR/build/android/"* \
         "$STAGE_DIR/host/qhen_serve/qhen_serve" \
         "$STAGE_DIR/host/qhen_ota_build/qhen_ota_build" \
         "$STAGE_DIR/host/qhen_validate/qhen_validate" \
         "$STAGE_DIR/android/qhen_pup_decrypt/qhen_pup_decrypt" \
         "$STAGE_DIR/android/qhen_unlock/qhen_unlock" \
         "$STAGE_DIR/android/qhen_init" \
         "$STAGE_DIR/android/qhen_unlock_init" || { echo "ERROR: install step failed or timed out: chmod +x" >&2; exit 1; }

# Probe ALL SEVEN staged components before the swap: a new binary
# that cannot run on this machine (e.g. a glibc mismatch) must be
# caught here, while failing leaves the old tree (and the old
# marker) completely untouched: no swap has run yet. Only
# qhen_serve gets a --help probe; invoking the other binaries with
# any argument could perform real work (build/decrypt/unlock), so
# for them a plain `test -x` executability check is the safe probe.
timeout 60 "$STAGE_DIR/host/qhen_serve/qhen_serve" --help >/dev/null || { echo "ERROR: staged qhen_serve does not run on this machine; aborting before the swap, the previous installed tree is untouched" >&2; exit 1; }
for _staged in "$STAGE_DIR/host/qhen_ota_build/qhen_ota_build" \
               "$STAGE_DIR/host/qhen_validate/qhen_validate" \
               "$STAGE_DIR/android/qhen_pup_decrypt/qhen_pup_decrypt" \
               "$STAGE_DIR/android/qhen_unlock/qhen_unlock" \
               "$STAGE_DIR/android/qhen_init" \
               "$STAGE_DIR/android/qhen_unlock_init"; do
  timeout 60 test -x "$_staged" || { echo "ERROR: staged component is missing or not executable: $_staged; aborting before the swap, the previous installed tree is untouched" >&2; exit 1; }
done

# Swap the staged tree into place: move the old components aside, move
# the staged components in, then remove the old tree. Every move is
# checked; a failure during the swap is reported loudly and EVERY old
# component is restored from $OLD_DIR, replacing whatever partial new
# state the failed swap left at the live path, so after a failed swap
# the tree is 100% the old generation, never a mixed-generation tree.
# (Restoring only the components missing from the live tree - the
# previous behaviour - left any already-swapped new component in
# place, which is exactly that mixed-generation outcome.)
# _pre_<comp> records whether the component existed before the swap:
# it tells a component whose old tree is still at the live path (its
# move-aside failed or was not reached - leave it alone) apart from a
# partial new component at a path that had no old generation (remove
# it, restoring the pre-swap absence).
mkdir -p "$OLD_DIR"
_swap_failed=0
for comp in build host android; do
  if [ -e "$HOME/Q-HEN/$comp" ]; then
    eval "_pre_${comp}=1"
  else
    eval "_pre_${comp}=0"
  fi
done
for comp in build host android; do
  if [ -e "$HOME/Q-HEN/$comp" ]; then
    timeout 1800 mv "$HOME/Q-HEN/$comp" "$OLD_DIR/$comp" || _swap_failed=1
  fi
done
if [ "$_swap_failed" -eq 0 ]; then
  for comp in build host android; do
    timeout 1800 mv "$STAGE_DIR/$comp" "$HOME/Q-HEN/$comp" || _swap_failed=1
  done
fi
if [ "$_swap_failed" -ne 0 ]; then
  echo "ERROR: swapping the staged Q-HEN tree into $HOME/Q-HEN failed partway; restoring the complete previous tree" >&2
  for comp in build host android; do
    _pre_var="_pre_${comp}"
    if [ -e "$OLD_DIR/$comp" ]; then
      # The old generation is in $OLD_DIR, so anything at the live
      # path now can only be partial new state: remove it, then move
      # the old component back.
      if timeout 1800 rm -rf "$HOME/Q-HEN/$comp"; then
        timeout 1800 mv "$OLD_DIR/$comp" "$HOME/Q-HEN/$comp" || echo "ERROR: could not restore the previous $comp tree from $OLD_DIR; the previous tree is kept under $OLD_DIR and will be preserved across retries (the next run moves it to a unique per-generation preserved location under $PRESERVED_DIR-<YYYYMMDD-HHMMSS>, which is kept and never auto-deleted by this script)" >&2
      else
        echo "ERROR: could not remove the partial new $comp tree at $HOME/Q-HEN/$comp; the previous tree is kept under $OLD_DIR and will be preserved across retries (the next run moves it to a unique per-generation preserved location under $PRESERVED_DIR-<YYYYMMDD-HHMMSS>, which is kept and never auto-deleted by this script)" >&2
      fi
    elif [ "${!_pre_var}" -eq 0 ] && [ -e "$HOME/Q-HEN/$comp" ]; then
      # No old generation existed for this component, so anything at
      # the live path is partial new state: remove it to restore the
      # pre-swap state.
      timeout 1800 rm -rf "$HOME/Q-HEN/$comp" || echo "ERROR: could not remove the partial new $comp tree at $HOME/Q-HEN/$comp" >&2
    fi
  done
  exit 1
fi
# Sanity check: probe ALL SEVEN installed components in place,
# exactly as staged above (qhen_serve via --help; the other six
# via the safe `test -x` executability probe, never invoked).
# The old tree in $OLD_DIR is NOT deleted before this check: if
# any probe fails, roll back to the old generation exactly like a
# swap failure above (marker is still written last, unchanged).
_post_failed=0
timeout 60 "$HOME/Q-HEN/host/qhen_serve/qhen_serve" --help >/dev/null || { echo "ERROR: installed qhen_serve does not run on this machine" >&2; _post_failed=1; }
for _installed in "$HOME/Q-HEN/host/qhen_ota_build/qhen_ota_build" \
                   "$HOME/Q-HEN/host/qhen_validate/qhen_validate" \
                   "$HOME/Q-HEN/android/qhen_pup_decrypt/qhen_pup_decrypt" \
                   "$HOME/Q-HEN/android/qhen_unlock/qhen_unlock" \
                   "$HOME/Q-HEN/android/qhen_init" \
                   "$HOME/Q-HEN/android/qhen_unlock_init"; do
  timeout 60 test -x "$_installed" || { echo "ERROR: installed component is missing or not executable: $_installed" >&2; _post_failed=1; }
done
if [ "$_post_failed" -ne 0 ]; then
  echo "ERROR: post-swap verification of the installed Q-HEN tree failed; restoring the complete previous tree" >&2
  for comp in build host android; do
    _pre_var="_pre_${comp}"
    if [ -e "$OLD_DIR/$comp" ]; then
      if timeout 1800 rm -rf "$HOME/Q-HEN/$comp"; then
        timeout 1800 mv "$OLD_DIR/$comp" "$HOME/Q-HEN/$comp" || echo "ERROR: could not restore the previous $comp tree from $OLD_DIR; the previous tree is kept under $OLD_DIR and will be preserved across retries (the next run moves it to a unique per-generation preserved location under $PRESERVED_DIR-<YYYYMMDD-HHMMSS>, which is kept and never auto-deleted by this script)" >&2
      else
        echo "ERROR: could not remove the failed new $comp tree at $HOME/Q-HEN/$comp; the previous tree is kept under $OLD_DIR and will be preserved across retries (the next run moves it to a unique per-generation preserved location under $PRESERVED_DIR-<YYYYMMDD-HHMMSS>, which is kept and never auto-deleted by this script)" >&2
      fi
    elif [ "${!_pre_var}" -eq 0 ] && [ -e "$HOME/Q-HEN/$comp" ]; then
      timeout 1800 rm -rf "$HOME/Q-HEN/$comp" || echo "ERROR: could not remove the failed new $comp tree at $HOME/Q-HEN/$comp" >&2
    fi
  done
  exit 1
fi

# Verification passed: write the marker FIRST (it stays strictly
# after the post-swap verification above), so an already-verified
# install is recorded even if the final cleanup below then fails.
# Write it atomically like the rest of the tree's canonical-file
# writes: to a .part file in the same directory, then rename over
# the marker. A direct truncate-and-write could leave a torn marker
# behind if it was interrupted partway. A failure here is loud and
# no RELEASE_OK follows it.
printf '%s\n' "$ARCHIVE_SHA" > "${MARKER}.part" || { echo "ERROR: could not write the Q-HEN install marker to ${MARKER}.part" >&2; exit 1; }
timeout 60 mv "${MARKER}.part" "$MARKER" || { echo "ERROR: could not move the Q-HEN install marker ${MARKER}.part into place as $MARKER" >&2; rm -f "${MARKER}.part"; exit 1; }

# Only now remove the old tree and the staging dir, and this final
# cleanup is NON-fatal: the new tree is live and verified and the
# marker already records it, so a cleanup failure or timeout must
# not fail the step (failing here would leave the marker at the old
# SHA in the previous order and make the next run redo everything).
# A failure only leaves the old/staging trees behind; warn loudly.
timeout 1800 rm -rf "$OLD_DIR" "$STAGE_DIR" || echo "WARN: final cleanup failed or timed out: rm -rf $OLD_DIR $STAGE_DIR; the verified Q-HEN install and its marker are already in place, and the leftover trees under $OLD_DIR and $STAGE_DIR can be removed manually" >&2
echo "RELEASE_OK: Q-HEN release binaries installed (archive sha256: $ARCHIVE_SHA)"
