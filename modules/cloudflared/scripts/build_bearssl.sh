#!/bin/sh
# Build the vendored BearSSL sources into a static archive for the external ELF.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-"$HOME/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc"}
AR=${AR:-"$HOME/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-ar"}
BEARSSL="$ROOT/third_party/bearssl"
BUILD="$BEARSSL/build"
ARCHIVE="$BEARSSL/libbearssl.a"

rm -rf "$BUILD" "$ARCHIVE"
mkdir -p "$BUILD"
find "$BEARSSL/src" -name '*.c' -print | sort | while IFS= read -r source; do
    relative=${source#"$BEARSSL/src/"}
    object="$BUILD/${relative%.c}.o"
    mkdir -p "$(dirname "$object")"
    "$CC" -Os -fPIC -fno-common -fvisibility=hidden -fno-unwind-tables \
        -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections \
        -I"$BEARSSL/inc" -I"$BEARSSL/src" -c "$source" -o "$object"
done
find "$BUILD" -name '*.o' -print | sort > "$BUILD/objects.txt"
"$AR" rcs "$ARCHIVE" $(cat "$BUILD/objects.txt")
echo "bearssl archive: $ARCHIVE"
