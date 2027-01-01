#!/usr/bin/env bash
# Build the FULL return-to-stock 8.0.0 OTA (qhen_ota_build --stock --unpatched).
# WARNING: this also erases the Q-HEN unlock and the Q-HEN recovery.
# The unlock method is fixed in firmware 8.0.0, so after sideloading
# this package Q-HEN can NEVER be installed on this Portal again.
# This cannot be undone.
# Input: the decrypted 8.0.0 zip from the decrypt step (kept in ~/Q-HEN).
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
rm -f PS_Portal_remote_player_8.0.0_stock_full.zip
timeout 3600 ./host/qhen_ota_build/qhen_ota_build --stock --unpatched \
    -i PS_Portal_remote_player_8.0.0.zip \
    -o PS_Portal_remote_player_8.0.0_stock_full.zip
[ -s PS_Portal_remote_player_8.0.0_stock_full.zip ] || { echo "ERROR: build output PS_Portal_remote_player_8.0.0_stock_full.zip is missing or empty; the build did not produce a valid output" >&2; exit 1; }
python3 -c "import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('PS_Portal_remote_player_8.0.0_stock_full.zip') else 1)" || { echo "ERROR: build output PS_Portal_remote_player_8.0.0_stock_full.zip is not a valid zip file; the build output is not verified" >&2; exit 1; }
ls -la PS_Portal_remote_player_8.0.0_stock_full.zip
echo "STOCK_FULL_DONE"
