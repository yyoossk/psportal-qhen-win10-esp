#!/usr/bin/env bash
# Rebuild the GSI OTA from the decrypted 8.0.0 zip to update an
# already-installed Portal to the latest Q-HEN. --no-wipe keeps user
# data and settings; it is only for GSI-to-GSI updates and must never
# be used for the first install from stock.
set -euo pipefail
cd "$HOME/Q-HEN" || exit 1
test -f PS_Portal_remote_player_8.0.0.zip || {
    echo "missing: PS_Portal_remote_player_8.0.0.zip (run the decrypt step first)"
    exit 1
}
python3 -c "import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('PS_Portal_remote_player_8.0.0.zip') else 1)" || {
    echo "not a zip: PS_Portal_remote_player_8.0.0.zip (run the decrypt step first)"
    exit 1
}
rm -f PS_Portal_remote_player_8.0.0_gsi_update.zip
timeout 3600 ./host/qhen_ota_build/qhen_ota_build --gsi --no-wipe \
    -i PS_Portal_remote_player_8.0.0.zip \
    -o PS_Portal_remote_player_8.0.0_gsi_update.zip
[ -s PS_Portal_remote_player_8.0.0_gsi_update.zip ] || { echo "ERROR: build output PS_Portal_remote_player_8.0.0_gsi_update.zip is missing or empty; the build did not produce a valid output" >&2; exit 1; }
python3 -c "import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('PS_Portal_remote_player_8.0.0_gsi_update.zip') else 1)" || { echo "ERROR: build output PS_Portal_remote_player_8.0.0_gsi_update.zip is not a valid zip file; the build output is not verified" >&2; exit 1; }
ls -la PS_Portal_remote_player_8.0.0_gsi_update.zip
echo "GSI_UPDATE_DONE"
