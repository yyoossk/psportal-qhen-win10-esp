#!/bin/bash
# Build this original project for all three targets and produce merged binaries.
set -u
cd "$(dirname "$0")"
export IDF_PATH="$PWD/esp-idf"
export IDF_TOOLS_PATH="$PWD/.espressif"
. "$IDF_PATH/export.sh" >/dev/null

build_one() {
  local target="$1" chip="$2" boot_off="$3" out="$4"
  local bdir="build-$target"
  echo "=== BUILD $target ==="
  idf.py -B "$bdir" set-target "$target" > "build-$target.log" 2>&1 || return 1
  idf.py -B "$bdir" build >> "build-$target.log" 2>&1 || return 1
  python -m esptool --chip "$chip" merge_bin \
    --flash_mode dio --flash_freq 40m --flash_size 4MB \
    -o "$out" \
    "$boot_off" "$bdir/bootloader/bootloader.bin" \
    0x8000 "$bdir/partition_table/partition-table.bin" \
    0x10000 "$bdir/psportal_original.bin" \
    0x190000 "$bdir/storage.bin" >> "build-$target.log" 2>&1 || return 1
  echo "OK $out"
}

fail=0
build_one esp32   esp32   0x1000 firmware-esp32-wroom-32.bin || fail=1
build_one esp32c3 esp32c3 0x0    firmware-esp32-c3.bin       || fail=1
build_one esp32s3 esp32s3 0x0    firmware-esp32-s3.bin       || fail=1
exit $fail
