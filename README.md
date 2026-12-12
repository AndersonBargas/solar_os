# solar

`solar` is the internal SolarOS developer/DevOps CLI. It automates:

- dispatching and watching the firmware GitHub Actions workflow;
- building/signing a module catalog for a firmware version;
- serving that catalog over HTTP for `pkg` installs and updates;
- building firmware locally with PlatformIO;
- flashing a full image and opening the serial monitor.

This is a **standalone orphan branch** (`solar`) that contains only this CLI.
It is intentionally not proposed for upstream merge. Keep it self-contained.

## Install

From the branch root:

```sh
go install .
```

The binary is named **`solar`**:

```sh
export PATH="$(go env GOPATH)/bin:$PATH"
solar version
solar help
```

If a command is not found, make sure `$(go env GOPATH)/bin` (or `GOBIN`) is in
`PATH`.

The CLI uses only the Go standard library. It shells out to `gh`, `pio`,
`python3`/`esptool` and `openssl` where needed; `solar doctor` reports what is
available.

## Quick start

```sh
solar doctor
solar workflow list --limit 5
solar workflow run \
  --ref feat/cloudflared \
  --environment seeed_reterminal_sticky \
  --watch \
  --download artifacts/cloudflared
```

For a local module catalog:

```sh
# Build a module package first (outside this branch).
CC=~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc \
  OUT=dist/cloudflared ./modules/cloudflared/scripts/package.sh

solar catalog build \
  --package dist/cloudflared \
  --out dist/catalog \
  --host-version 4.19.5 \
  --private-key /path/to/ota_signing_private.pem

solar catalog serve --root dist/catalog --addr 0.0.0.0:8088
```

Then point a firmware build at `http://<your-ip>:8088` and at the matching
public key.

## Commands

### `solar workflow`

Wraps the GitHub CLI:

```sh
solar workflow run [flags]
solar workflow list [flags]
solar workflow view <run-id> [--log]
```

`workflow run` flags:

| Flag | Default | Meaning |
|---|---|---|
| `--ref` | `beta` | branch/tag/commit to build |
| `--environment`, `--env` | `seeed_reterminal_sticky` | PlatformIO environment |
| `--workflow-ref` | `main` | ref that contains the workflow file |
| `--repo` | `$SOLAR_REPO` or `AndersonBargas/solar_os` | GitHub repository |
| `--workflow` | `build-firmware.yml` | workflow file/ID |
| `--catalog-url` | empty | custom module catalog base URL |
| `--public-key` | empty | PEM public key file for that catalog |
| `--watch` | false | wait for completion |
| `--download` | empty | artifact destination directory |
| `--flash` | false | download the run and flash the newest `*-full.bin` |
| `--port` | empty | serial port for `--flash` |
| `--baud` | `460800` | flash baud rate |
| `--chip` | `esp32s3` | chip name for esptool |
| `--json` | false | print the run as JSON |
| `--dry-run` | false | print the `gh` command without running it |
| `--find-timeout` | `45s` | how long to wait for the new run to appear |

`--catalog-url` and `--public-key` map to the workflow inputs `catalog_url`
and `ota_public_key`. `--public-key` reads the PEM locally and sends it
**base64-encoded on one line**; the private key never leaves the local machine.

> The target workflow must declare `catalog_url` and `ota_public_key`. If it
> does not, `gh workflow run` rejects the unknown inputs. The patch that adds
> them lives in the `feat/solar` branch; it is not on `main` yet. Without that
> patch, use only `--ref` and `--environment`.

`--flash` implies `--watch`; if `--download` is empty it uses a temporary
directory and removes it after flashing. The newest `*-full.bin` in the
artifact is selected.

### `solar catalog`

```sh
solar catalog build \
  --package dist/cloudflared \
  --out dist/catalog \
  --host-version 4.19.5 \
  --private-key /secure/ota_signing_private.pem

solar catalog serve --root dist/catalog --addr 127.0.0.1:8088
```

`catalog build`:

1. reads `catalog-entry.json` and the artifact from the package;
2. copies the artifact to `<out>/<host-version>/job/...`;
3. writes a schema-v3 `catalog.json`;
4. signs the exact catalog bytes with ECDSA P-256/SHA-256;
5. writes `catalog.sig` (base64) and `catalog.sig.der` (DER).

The result follows the firmware layout:

```text
dist/catalog/4.19.5/
  catalog.json
  catalog.sig
  catalog.sig.der
  job/cloudflared/0.3.0/<sha>.elf
```

`catalog serve` is a static HTTP file server with `Cache-Control: no-store`.
The default `127.0.0.1:8088` is local-only; use `0.0.0.0:8088` for the device.
There is no TLS, authentication or write support. It is a LAN/test-bench
server, not a production origin.

The firmware fetches:

```text
<catalog-url>/<firmware-version>/catalog.json
<catalog-url>/<firmware-version>/catalog.sig
```

A new firmware version needs its own `<host-version>` catalog directory.

### `solar catalog serve` — virtual catalog

For a quick test, serve a catalog built around a single ELF without creating a
persistent catalog directory:

```sh
solar catalog serve \
  --elf modules/cloudflared/build/solaros_cloudflared.job.elf \
  --id cloudflared \
  --version 0.3.0 \
  --host-version 4.19.5 \
  --private-key /secure/ota_signing_private.pem \
  --addr 0.0.0.0:8088
```

It hashes the ELF, builds and signs the catalog **entirely in memory**, and
serves the ELF directly from its original path. No package, catalog directory or
temporary files are created. The output looks like:

```text
virtual catalog: artifact=.../solaros_cloudflared.job.elf host=4.19.5
artifact URL: http://0.0.0.0:8088/4.19.5/job/cloudflared/0.3.0/<sha>.elf
catalog URL: http://0.0.0.0:8088/4.19.5/catalog.json
serving at http://0.0.0.0:8088
```

The device URL is `http://<mac-lan-ip>:8088`; the firmware appends
`/4.19.5/catalog.json`. The signing public key must match the firmware's
`SOLAR_OS_OTA_PUBLIC_KEY_FILE`.

To wrap an existing package instead of a bare ELF, use:

```sh
solar catalog serve \
  --package dist/cloudflared \
  --host-version 4.19.5 \
  --private-key /secure/ota_signing_private.pem \
  --addr 0.0.0.0:8088
```

`--package` preserves the real `catalog-entry.json` metadata; the bare `--elf`
mode synthesizes it and is intended for quick tests. In `--elf` mode the
defaults are `--id cloudflared`, `--type job`, `--lifecycle-abi 1`,
`--minimum-host-api-size 20`, `--target esp32s3`.

### Multi-module and watch

Serve several synthetic modules in one catalog:

```sh
solar catalog serve \
  --module cloudflared=0.3.0=/path/to/cloudflared.elf \
  --module other=1.0.0=/path/to/other.elf \
  --host-version 4.19.5 \
  --private-key /secure/ota_signing_private.pem \
  --addr 0.0.0.0:8088
```

`--module` accepts `id=version=path` or `id=path` when the global `--version` is
set. It can be repeated and is still entirely in memory.

Add `--watch` to any virtual mode to rebuild the catalog/signature when the
source ELF or package entry changes. The new signature and artifact hash are
visible on the next request; no files are written.

### `solar elf`

```sh
solar elf inspect modules/cloudflared/build/solaros_cloudflared.job.elf
solar elf inspect --json --max-size 2097152 job.elf
```

Reports size vs the 2 MiB default limit, SHA-256, ELF machine, entry point and
imported symbols. Exits nonzero if the size or expected machine
(`--machine`, default `EM_XTENSA`) fails the check.

### `solar tunnel`

```sh
solar tunnel check sol.andersonbargas.com \
  --token-file /flash/cf.token
```

Decodes the token **without printing it**, compares the tunnel ID with an
optional `--tunnel-id` and with a visible `*.cfargotunnel.com` CNAME, then
performs an HTTPS GET and reports status/latency/server/cf-ray. A 5xx response
or tunnel-ID mismatch exits nonzero. Use `--json` for machine-readable output.

### `solar key`

```sh
solar key generate --out /secure/cloudflared-signing
solar key inspect /secure/cloudflared-signing/public.pem
```

Generates a P-256 private/public PEM pair (`private.pem`, `public.pem`) and
prints the public-key SHA-256 fingerprint. `inspect` accepts either file.
Generated keys are never committed.

### `solar release`

```sh
solar release module \
  --package dist/cloudflared \
  --host-version 4.19.5 \
  --private-key /secure/ota_signing_private.pem \
  --public-key /secure/ota_signing_public.pem \
  --out dist/release
```

Builds the persistent catalog layout and, when `--public-key` is given, verifies
the signature after writing. It does not upload; upload the output with your
chosen storage/CDN tool.

### `solar clean` and `solar status`

```sh
solar clean                 # dry run: dist/, artifact/, artifacts/
solar clean --force         # remove them
solar status
solar status --json
```

`status` combines the current git branch/commit/dirty state, latest workflow
run, PlatformIO path and serial ports. `clean` refuses non-directories and only
touches the named/default output directories.

### `solar firmware`

```sh
solar firmware build \
  --environment seeed_reterminal_sticky \
  --catalog-url http://192.168.1.89:8088 \
  --public-key /path/to/ota_signing_public.pem
```

This runs PlatformIO with:

```text
SOLAR_OS_MODULE_REPOSITORY_URL=<catalog-url>
SOLAR_OS_OTA_PUBLIC_KEY_FILE=<absolute public key path>
```

`--project-dir` selects the SolarOS checkout. The CLI also searches upward for
`platformio.ini` and for a PlatformIO binary in `.platformio-core/penv/bin/pio`
or `$HOME/.platformio/penv/bin/pio`.

### `solar flash` and `solar monitor`

```sh
solar flash --image artifacts/cloudflared/...-full.bin --port /dev/cu.usbmodem...
solar monitor --port /dev/cu.usbmodem... --baud 115200
```

`flash` writes a full image at offset `0x0` using `python3 -m esptool`.
`monitor` runs `pio device monitor`. Prefer the `full.bin` artifact; flashing an
app-only image does not update the bootloader/partition table.

### `solar doctor`

```sh
solar doctor
solar doctor --json
```

Checks `gh`, `pio`, `git`, `go`, `openssl`, `python3`, GitHub authentication and
serial ports. It reports resolved paths, which is useful when PlatformIO is
not on `PATH`.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `SOLAR_REPO` | `AndersonBargas/solar_os` | default GitHub repository |
| `SOLAR_WORKFLOW` | `build-firmware.yml` | default workflow file |
| `SOLAR_GH` | `gh` | GitHub CLI binary |
| `SOLAR_PIO` | auto-detected | PlatformIO binary |

## Local catalog: full flow

```sh
# 1. Build the module package (the module source lives in the SolarOS repo).
OUT=dist/cloudflared ./modules/cloudflared/scripts/package.sh

# 2. Sign a catalog for the firmware version that will fetch it.
solar catalog build \
  --package dist/cloudflared \
  --out dist/catalog \
  --host-version 4.19.5 \
  --private-key /secure/ota_signing_private.pem

# 3. Serve it on the LAN.
solar catalog serve --root dist/catalog --addr 0.0.0.0:8088

# 4. Build firmware with the matching URL and public key.
solar firmware build \
  --environment seeed_reterminal_sticky \
  --catalog-url http://192.168.1.89:8088 \
  --public-key /secure/ota_signing_public.pem

# 5. Flash and install the module through the device pkg/TUI.
solar flash --image dist/firmware/...-full.bin --port /dev/cu.usbmodem...
```

The private key is used only by `catalog build`. Never place it in this branch,
in the firmware repository, or in a GitHub workflow. Only the public key is
sent to the workflow.

## Maintenance guide for agents

This section is intentionally explicit: future coding agents should be able to
continue without rediscovering the design.

### Shape

- Root package `main`, module `github.com/AndersonBargas/solar`.
- `go install .` from the branch root must always produce a binary named
  `solar`.
- Single commit, orphan branch; no upstream history or merge target.
- Standard library only. Do not add dependencies unless the CLI genuinely
  needs something the stdlib cannot do.
- No generated binaries, keys, tokens or `go.sum` should be committed.

### File map

| File | Responsibility |
|---|---|
| `main.go` | command dispatch, shared runner, project/PIO discovery, usage |
| `workflow.go` | `gh workflow run/list/view`, run lookup, watch/download |
| `catalog.go` | package layout, schema-v3 JSON, ECDSA signing, copy |
| `serve.go` | in-memory/static catalog HTTP server, multi-module and watch |
| `firmware.go` | `pio run`, `esptool` flash, serial monitor |
| `doctor.go` | prerequisite/auth/serial-port checks |
| `elf.go` | native ELF size/hash/machine/imports inspection |
| `tunnel.go` | token/DNS/public HTTP check |
| `key.go` | P-256 key generation/inspection |
| `release.go` | persistent catalog build + signature verification |
| `clean.go` | safe removal of output directories |
| `status.go` | branch, workflow, PlatformIO and serial summary |
| `catalog_test.go`, `key_test.go`, `tunnel_test.go`, `workflow_test.go` | tests |
| `README.md` | this file |
| `AGENTS.md` | short agent checklist |

### Invariants

1. **Catalog schema:** keep
   `{"schema":"solaros.module_catalog","schema_version":3,"project":"SolarOS",
   "host":{...},"modules":[...]}`. The module entry is copied from
   `catalog-entry.json`; do not rewrite artifact paths.
2. **Signature:** sign the exact bytes written to `catalog.json` with
   ECDSA P-256/SHA-256. `catalog.sig` is standard base64 (one line, trailing
   newline is fine); `catalog.sig.der` is the raw ASN.1 signature.
3. **Public-key input:** the workflow input `ota_public_key` is **base64 of the
   PEM**, not PEM with newlines. The CLI performs this encoding. The private
   key must remain local.
4. **Workflow dispatch:** `workflow_dispatch` only appears when the workflow
   file exists on the repository default branch. `--workflow-ref` selects where
   the workflow file lives; `--ref` selects what is built.
5. **No secrets in logs:** never print the Cloudflare token, Wi-Fi credentials,
   private keys, or the contents of `/flash/cf.token`. Public keys are fine.
6. **LAN-only server:** `catalog serve` is plain HTTP. Do not describe it as a
   production endpoint; use a trusted HTTPS origin for production.
7. **Per-firmware catalog:** the firmware appends `<SOLAR_OS_VERSION>/` before
   `catalog.json`. Do not use one global catalog path unless the firmware lookup
   changes.
8. **Error style:** return actionable errors; `main` prefixes them with
   `solar:`. Commands should be safe by default; destructive operations
   (`flash`) must require explicit `--image`/`--port`.

### Test and verify

Run from the branch root:

```sh
gofmt -l .
go vet ./...
go test ./...
go build -o /tmp/solar .
/tmp/solar version
/tmp/solar doctor
```

Smoke-test the catalog without hardware:

```sh
rm -rf /tmp/solar-catalog-test
/tmp/solar catalog build \
  --package /tmp/cloudflared-pkg \
  --out /tmp/solar-catalog-test \
  --host-version 4.19.5 \
  --private-key /tmp/cloudflared-ota-test/private.pem
openssl dgst -sha256 -verify /tmp/cloudflared-ota-test/public.pem \
  -signature /tmp/solar-catalog-test/4.19.5/catalog.sig.der \
  /tmp/solar-catalog-test/4.19.5/catalog.json
```

Then start `catalog serve` on a free port and check `catalog.json`,
`catalog.sig` and the artifact return 200.

### Adding a command

1. Add the dispatch entry in `main.go` and the usage line.
2. Use a dedicated `flag.NewFlagSet`; return `flag.ErrHelp` as `nil`.
3. Put the implementation in a focused file; keep `os/exec` calls behind a
   helper with inherited stdio.
4. Add a table row here and a short note to `AGENTS.md`.
5. Add tests for pure logic; use `--dry-run` for command construction.

### Known limits

- `workflow run` depends on an authenticated `gh`; there is no REST fallback.
- Run lookup polls `gh run list` for a new `workflow_dispatch` run; it is not
  instantaneous and can time out on a slow GitHub API.
- `catalog build` expects the `catalog-entry.json` layout emitted by
  `package.sh`; it is not a general package builder.
- `catalog serve` has no TLS, auth, write or upload support.
- `flash` assumes `esptool` is installed for `python3`.
- The catalog signing key is ECDSA P-256; RSA keys are rejected.
- `tunnel check` cannot see the CNAME when Cloudflare hides it behind the proxy;
  it still checks the token ID and the public HTTP response.
- `release module` writes locally; it does not upload to S3/R2/CDN.
- `catalog --watch` polls file metadata on each request; there is no filesystem
  watcher and no debounce.

## Troubleshooting

| Symptom | Check |
|---|---|
| `gh not found` | install GitHub CLI or set `SOLAR_GH` |
| `pio not found` | set `SOLAR_PIO` to `.platformio-core/penv/bin/pio`; run `solar doctor` |
| `gh workflow run` rejects inputs | workflow on the default branch does not declare `catalog_url`/`ota_public_key` |
| catalog 404 | URL must be `<base>/<firmware-version>/catalog.json`; check `--root` and `--addr` |
| signature verify fails | public/private key mismatch, or catalog bytes changed after signing |
| device cannot reach catalog | server bound to `127.0.0.1`; use `0.0.0.0` and the Mac's LAN IP |
| `solar` not found after install | add `$(go env GOPATH)/bin` or `GOBIN` to `PATH` |

## Security notes

- The local catalog server exposes only public artifacts and a public
  signature. It must still be limited to a trusted LAN.
- Do not commit `/flash/cf.token`, Wi-Fi passwords, private keys, build
  artifacts or device logs.
- Do not paste a Cloudflare tunnel token into an issue, README or log.
