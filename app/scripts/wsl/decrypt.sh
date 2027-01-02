#!/usr/bin/env bash
# Decrypt PS_Portal_remote_player_8.0.0.pup ON the rooted Portal, pull the .zip to ~/Q-HEN.
# Requires root adb over TCP 5555 (Phase 5).   Usage: PORTAL_IP=<PORTAL_IP> ./decrypt.sh
set -uo pipefail
PORTAL_IP="${PORTAL_IP:?set PORTAL_IP to the Portal LAN address}"
export ANDROID_ADB_SERVER_PORT="${ANDROID_ADB_SERVER_PORT:-5038}"
PUP_URL='http://dwc.dl.playstation.net/dwc/prod/M1zrjgm2VFNiAdesQ9RJWXY5ILZkhE0o/package/2026_1116/3443b923502bd29b5ab564c8e9b5e6772120933fd413b3c9bf1e599e8fce03bd/PS_Portal_remote_player_8.0.0.pup'
cd "$HOME/Q-HEN" || exit 1

timeout 120 adb connect "$PORTAL_IP:5555" || { echo "ERROR: adb connect to $PORTAL_IP:5555 failed; decrypt cannot proceed without the connection" >&2; exit 6; }
# Informational only: show the free space on /data before the decrypt;
# this step is display-only, so its failure is deliberately discarded
# (|| true) and must not affect the rest of the run.
timeout 120 adb -s "$PORTAL_IP:5555" shell 'df -h /data' || true
timeout 600 adb -s "$PORTAL_IP:5555" push android/qhen_pup_decrypt/qhen_pup_decrypt /data/local/tmp/ || exit 2
timeout 120 adb -s "$PORTAL_IP:5555" shell chmod 755 /data/local/tmp/qhen_pup_decrypt || exit 3

# ~1257 MB output, ~6 min at ~3.4 MB/s over Wi-Fi. Streams + decrypts on the fly (no temp copy).
timeout 1800 adb -s "$PORTAL_IP:5555" shell "/data/local/tmp/qhen_pup_decrypt -i $PUP_URL -o /data/ota_package/PS_Portal_remote_player_8.0.0.zip"
rc=$?
[ "$rc" -eq 0 ] || { echo "decrypt failed rc=$rc"; exit "$rc"; }

# 1.32 GB pull over wireless adb: ~2 MB/s, ~10 min. Pull to a .part
# name and verify THAT file; only a fully verified pull is moved over
# the canonical name, so a failed pull leaves the previous verified
# in-WSL zip untouched instead of destroying it.
rm -f PS_Portal_remote_player_8.0.0.zip.part
timeout 1800 adb -s "$PORTAL_IP:5555" pull /data/ota_package/PS_Portal_remote_player_8.0.0.zip ./PS_Portal_remote_player_8.0.0.zip.part || { echo "ERROR: adb pull of /data/ota_package/PS_Portal_remote_player_8.0.0.zip failed; any previous verified PS_Portal_remote_player_8.0.0.zip is left untouched" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 4; }
DEVICE_SIZE="$(timeout 120 adb -s "$PORTAL_IP:5555" shell stat -c %s /data/ota_package/PS_Portal_remote_player_8.0.0.zip 2>/dev/null)" || { echo "ERROR: could not query the on-device size of /data/ota_package/PS_Portal_remote_player_8.0.0.zip; decrypt output is not verified" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 5; }
DEVICE_SIZE="$(printf '%s' "$DEVICE_SIZE" | tr -d '[:space:]\r')"
[ -n "$DEVICE_SIZE" ] && [ "$DEVICE_SIZE" -eq "$DEVICE_SIZE" ] 2>/dev/null || { echo "ERROR: could not query the on-device size of /data/ota_package/PS_Portal_remote_player_8.0.0.zip (got: ${DEVICE_SIZE:-empty}); decrypt output is not verified" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 5; }
ls -la PS_Portal_remote_player_8.0.0.zip.part || { echo "ERROR: could not list the pulled PS_Portal_remote_player_8.0.0.zip.part; decrypt output is not verified" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 5; }
[ -s PS_Portal_remote_player_8.0.0.zip.part ] || { echo "ERROR: the pulled PS_Portal_remote_player_8.0.0.zip.part is empty; decrypt output is not verified" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 5; }
timeout 1800 python3 -c "import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('PS_Portal_remote_player_8.0.0.zip.part') else 1)" || { echo "ERROR: the pulled PS_Portal_remote_player_8.0.0.zip.part is not a valid zip file (the pull may have been truncated); decrypt output is not verified" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 5; }
timeout 1800 python3 -c "import zipfile,sys; sys.exit(0 if zipfile.ZipFile('PS_Portal_remote_player_8.0.0.zip.part').testzip() is None else 1)" || { echo "ERROR: the pulled PS_Portal_remote_player_8.0.0.zip.part fails the zip CRC test (a member is corrupted); decrypt output is not verified" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 5; }
LOCAL_SIZE="$(stat -c %s PS_Portal_remote_player_8.0.0.zip.part)" || { echo "ERROR: could not determine the local size of the pulled PS_Portal_remote_player_8.0.0.zip.part; decrypt output is not verified" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 5; }
[ "$LOCAL_SIZE" = "$DEVICE_SIZE" ] || { echo "ERROR: the pulled PS_Portal_remote_player_8.0.0.zip.part size ($LOCAL_SIZE bytes) does not match the on-device size ($DEVICE_SIZE bytes); the pull may have been truncated, decrypt output is not verified" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 5; }
# All verification has passed on the .part file; only now move it over
# the canonical name, replacing the previous verified zip.
mv PS_Portal_remote_player_8.0.0.zip.part PS_Portal_remote_player_8.0.0.zip || { echo "ERROR: could not move the verified PS_Portal_remote_player_8.0.0.zip.part into place as PS_Portal_remote_player_8.0.0.zip; decrypt output is not verified" >&2; rm -f PS_Portal_remote_player_8.0.0.zip.part; exit 5; }
# All verification has passed; only now remove the on-device copy, so a
# failed check above leaves it in place for a re-pull instead of forcing
# a full re-decrypt.
timeout 120 adb -s "$PORTAL_IP:5555" shell rm -f /data/ota_package/PS_Portal_remote_player_8.0.0.zip || echo "WARN: could not delete /data/ota_package/PS_Portal_remote_player_8.0.0.zip on the Portal; the pulled zip is kept locally, but the on-device copy may still exist" >&2
echo "DECRYPT_DONE"
