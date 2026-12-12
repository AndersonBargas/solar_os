# cloudflared job

Native SolarOS job that exposes one local HTTP port through a Cloudflare
quick tunnel. It speaks the connector protocol directly; it does not run the
Go cloudflared binary.

```text
job start cloudflared 8080
job status cloudflared
job stop cloudflared
```

The job creates an anonymous `trycloudflare.com` tunnel at start, registers
with the edge over HTTP/2, and proxies edge requests to
`http://127.0.0.1:<port>`. The hostname is written to the system log.

## Requirements

- ESP32-S3 with PSRAM and Wi-Fi.
- Firmware with the appended `net.tls_connect_ca` ABI method and the `libc`,
  `memory`, `crypto`, `thread`, `net`, and (optionally) `log` services.
- The pinned Cloudflare Origin CA roots in `src/cloudflare_ca.h`.

## Build

```sh
python3 scripts/build_native_component.py \
  --manifest modules/cloudflared/module.toml \
  --cc ~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc \
  --mode external \
  --output build/cloudflared
```

The artifact is `solaros_cloudflared.job.elf`. The host-side protocol tests and
the `scripts/minimal-e2e.sh` harness live in this directory; they are not part
of the device ELF.

`scripts/package.sh` builds the ELF, lays it out as
`jobs/cloudflared/<version>/<sha256>.elf`, and emits a catalog entry with the
signed-catalog shape. Publishing still needs the OTA signing key and the
`solar-os.eu/ota/modules` catalog update; the private key is not in this
repository.

```sh
CC=~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc \
  OUT=dist/cloudflared ./scripts/package.sh
```

## Limits

- HTTP only (no WebSocket upgrade).
- Quick tunnels only; named tunnel tokens are not loaded yet.
- Request bodies are capped at 16 KiB and origin responses at 256 KiB.
- A quick tunnel is public while the job runs. Do not expose authenticated
  surfaces without an additional access layer.
