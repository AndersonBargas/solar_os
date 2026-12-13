#!/bin/sh
# Build mbedTLS/PSA as a private static archive for the external ELF.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-"$HOME/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc"}
AR=${AR:-"$HOME/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-ar"}
MBEDTLS="$ROOT/third_party/mbedtls"
BUILD="$MBEDTLS/build"
ARCHIVE="$MBEDTLS/libmbedtls.a"

rm -rf "$BUILD" "$ARCHIVE"
mkdir -p "$BUILD"
find "$MBEDTLS/library" -maxdepth 1 -name '*.c' -print | sort | while IFS= read -r source; do
    object="$BUILD/$(basename "${source%.c}").o"
    "$CC" -Os -fPIC -fno-common -fvisibility=hidden -fno-unwind-tables \
        -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections \
        -I"$MBEDTLS" -I"$MBEDTLS/include" -I"$MBEDTLS/library" \
        -DMBEDTLS_CONFIG_FILE='"cf_mbedtls_config.h"' \
        -c "$source" -o "$object"
done
find "$BUILD" -name '*.o' -print | sort > "$BUILD/objects.txt"
"$AR" rcs "$ARCHIVE" $(cat "$BUILD/objects.txt")
echo "mbedtls archive: $ARCHIVE"
