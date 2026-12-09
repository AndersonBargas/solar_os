# Firmware artifact workflow

`.github/workflows/build-firmware.yml` builds the firmware for an arbitrary
branch, tag or commit of this fork and uploads a flashable artifact. The
workflow lives on its own branch so an in-progress feature branch does not need
to carry CI changes.

## Run it

From the GitHub web interface:

1. Open **Actions → Build firmware artifact**.
2. Select the **ci/firmware-artifact** branch.
3. Choose **Run workflow**.
4. Fill in:
   - `ref`: branch, tag or commit to build, for example `feat/sshd`.
   - `environment`: PlatformIO environment, for example
     `seeed_reterminal_sticky`. The available names are the `[env:...]`
     entries in `platformio.ini`.
5. Download the artifact from the completed run.

From a workstation with the GitHub CLI:

```text
gh workflow run build-firmware.yml \
  --repo AndersonBargas/solar_os \
  --ref ci/firmware-artifact \
  -f ref=feat/sshd \
  -f environment=seeed_reterminal_sticky
```

Actions must be enabled on the fork. The workflow uses only the repository
token and no secrets.

## Artifact contents

- `<environment>-<commit>-full.bin` — bootloader, partition table, initial OTA
  data and application, written at offset `0x0`.
- `<environment>-<commit>-app.bin` — application image for offset `0x10000`.
- `bootloader.bin`, `partitions.bin`, `ota_data_initial.bin`,
  `flasher_args.json`, `flash_args` when the build provides them.
- `SHA256SUMS` and `FLASH.md` with the exact flash command for the build.

Flash the full image with:

```text
esptool.py --chip <chip> -p /dev/ttyACM0 -b 460800 write_flash 0x0 <environment>-<commit>-full.bin
```

The build reuses the PlatformIO package cache keyed by `platformio.ini`. The
first run downloads the ESP-IDF framework, the pioarduino platform and the
component dependencies, so it takes considerably longer than later runs.

## Limits

- The workflow builds the fork repository only; upstream branches must be
  fetched into the fork first.
- One artifact is produced per run. The job timeout is 150 minutes and the
  artifact is retained for 14 days.
- The full image does not include the data partition; it does not erase stored
  files unless `erase_flash` is used separately.
