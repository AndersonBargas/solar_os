#!/bin/sh
# Build the native ELF and emit one signed-catalog-shaped module entry.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PROJECT=$(CDPATH= cd -- "$ROOT/../.." && pwd)
OUT=${OUT:-"$PROJECT/dist/cloudflared"}
CC=${CC:-"$HOME/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc"}
AR=${AR:-"$HOME/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-ar"}

"$ROOT/scripts/build_mbedtls.sh"
python3 "$PROJECT/scripts/build_native_component.py" \
    --manifest "$ROOT/module.toml" --cc "$CC" --mode external --output "$OUT/build" >/dev/null

NAME=solaros_cloudflared.job.elf
SHA=$(shasum -a 256 "$OUT/build/$NAME" | awk '{print $1}')
SIZE=$(wc -c < "$OUT/build/$NAME" | tr -d ' ')
VERSION=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["version"])' "$ROOT/module.toml")
STAGE="$OUT/job/cloudflared/$VERSION"
mkdir -p "$STAGE"
cp "$OUT/build/$NAME" "$STAGE/$SHA.elf"

python3 - "$ROOT/module.toml" "$OUT/catalog-entry.json" "$SHA" "$SIZE" <<'PY'
import json, sys, tomllib
from pathlib import Path
module_path, output, sha, size = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
meta = tomllib.loads(Path(module_path).read_text())
entry = {
    "type": meta["type"],
    "id": meta["id"],
    "name": meta["name"],
    "version": meta["version"],
    "description": meta["description"],
    "lifecycle_abi": meta["lifecycle_abi"],
    "minimum_host_api_size": meta["minimum_host_api_size"],
    "required_capabilities": meta.get("required_capabilities", []),
    "required_services": meta.get("required_services", []),
    "dependencies": [],
    "artifact": {
        "path": f'{meta["type"]}/{meta["id"]}/{meta["version"]}/{sha}.elf',
        "size": size,
        "sha256": sha,
    },
}
Path(output).write_text(json.dumps(entry, indent=2) + "\n")
PY

echo "artifact: $STAGE/$SHA.elf"
echo "catalog entry: $OUT/catalog-entry.json"
