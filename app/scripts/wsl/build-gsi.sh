#!/usr/bin/env bash
# Build the Android 15 GSI OTA from the decrypted 8.0.0 zip.
# Downloads Google's GSI (gsi_gms_arm64, ~1.5 GB), repacks and signs the OTA (~3-4 min).
# Add --no-wipe when updating an existing Q-HEN install and keeping user data.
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
rm -f PS_Portal_remote_player_8.0.0_gsi.zip
timeout 3600 ./host/qhen_ota_build/qhen_ota_build --gsi \
    -i PS_Portal_remote_player_8.0.0.zip \
    -o PS_Portal_remote_player_8.0.0_gsi.zip "$@"
[ -s PS_Portal_remote_player_8.0.0_gsi.zip ] || { echo "ERROR: build output PS_Portal_remote_player_8.0.0_gsi.zip is missing or empty; the build did not produce a valid output" >&2; exit 1; }
python3 -c "import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('PS_Portal_remote_player_8.0.0_gsi.zip') else 1)" || { echo "ERROR: build output PS_Portal_remote_player_8.0.0_gsi.zip is not a valid zip file; the build output is not verified" >&2; exit 1; }
ls -la PS_Portal_remote_player_8.0.0_gsi.zip
echo "GSI_DONE"
