# CI workflows

This branch holds the fork's GitHub Actions workflows and nothing else: no
firmware source, no build scripts. It is the fork's default branch so
`workflow_dispatch` is exposed in the Actions tab, and so no feature branch has
to carry CI changes.

Every workflow runs manually with an explicit `ref` input. Nothing triggers on
push, so a commit on a feature branch never starts a firmware build or a
regression run.

| Workflow | File | What it does | Inputs |
| --- | --- | --- | --- |
| Build firmware artifact | `.github/workflows/build-firmware.yml` | Builds one PlatformIO environment from any ref and uploads a flashable image set | `ref`, `environment`, `catalog_url`, `ota_public_key` |
| Port flush regression | `.github/workflows/port-flush-regression.yml` | Runs the host-side port/flush test set against any ref | `ref` |
| Port flush size A/B | `.github/workflows/size-ab.yml` | Builds the v4.19.5 flush base and head and uploads size evidence | none (SHAs pinned in the matrix) |

## Choosing the ref

The workflows check out from `AndersonBargas/solar_os` only and never fetch
upstream, so every `ref` must already exist in the fork: `feat/*`, `exp/*`,
`solar`, or a tag pushed here. There is no `beta` mirror in the fork; push it
first if it needs to be built:

```text
git push origin upstream/beta:beta
```

`feat/port-flush` is the convenience default for the build and the regression.
It is only a default: update it or pick another ref.

## Running

From the GitHub web interface:

1. Open **Actions** and choose the workflow.
2. Choose **Run workflow**, with **Use workflow from** set to `ci/workflows`.
3. Fill the inputs and run.
4. Download the artifacts from the completed run.

From a workstation with the GitHub CLI:

```text
gh workflow run build-firmware.yml \
  --repo AndersonBargas/solar_os \
  --ref ci/workflows \
  -f ref=feat/port-flush \
  -f environment=seeed_reterminal_sticky
```

With a custom module catalog:

```text
gh workflow run build-firmware.yml \
  --repo AndersonBargas/solar_os \
  --ref ci/workflows \
  -f ref=feat/cloudflared \
  -f environment=seeed_reterminal_sticky \
  -f catalog_url=http://192.168.1.89:8088 \
  -f ota_public_key="$(base64 < public.pem | tr -d '\n')"
```

```text
gh workflow run port-flush-regression.yml \
  --repo AndersonBargas/solar_os \
  --ref ci/workflows \
  -f ref=feat/port-flush

gh workflow run size-ab.yml \
  --repo AndersonBargas/solar_os \
  --ref ci/workflows
```

The `solar` CLI wraps the same dispatch: `solar workflow run --ref <ref>` uses
`--workflow-ref ci/workflows` by default.

## Inputs

| Input | Workflow | Meaning |
| --- | --- | --- |
| `ref` | build, regression | branch, tag or commit to build or test; must exist in the fork |
| `environment` | build | PlatformIO environment; the valid names are the `[env:...]` entries in `platformio.ini` |
| `catalog_url` | build | custom module catalog base URL; empty uses the firmware default |
| `ota_public_key` | build | optional base64-encoded PEM public key matching a custom catalog |

`ota_public_key` is the **base64 of the PEM on one line**, not PEM with
newlines. Only the public key is sent; never pass the private signing key.

## Artifacts

The build produces, per run:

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

## Limits

- Build timeout is 150 minutes; artifacts are retained for 14 days and only one
  artifact is produced per run.
- The first build downloads the ESP-IDF framework, the pioarduino platform and
  the component dependencies, so it is considerably slower than later runs.
- The full image does not include the data partition; stored files are not
  erased unless `erase_flash` is used separately.
- `size-ab` builds two full images (up to 90 minutes per matrix entry) and
  uploads `size-A.txt`, `size-B.txt`, the map and an evidence log per ref.
- The port regression installs `build-essential`, `libssl-dev` and
  `zlib1g-dev` and uploads the test log for 14 days.
- The workflows use only the repository token and no secrets. Actions must be
  enabled on the fork.

## History

This branch replaces the old `ci/firmware-artifact`, `ci/port-flush-tests` and
`ci/size-ab` branches and the fork's `main`, which existed only to host these
workflows. The firmware history lives in `beta`, `feat/*`, `exp/*`, `solar` and
the upstream repository.
