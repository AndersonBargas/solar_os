# cloudflared job

Native SolarOS job that exposes one local HTTP/WebSocket port through a
Cloudflare quick or named tunnel. It speaks the connector protocol directly;
it does not run the Go cloudflared binary.

```text
job start cloudflared 8080
job start cloudflared 8080 eyJhIjoi...<token>
job start cloudflared 8080 /sd/cloudflared.token
job status cloudflared
job stop cloudflared
```

With only the port, the job creates an anonymous `trycloudflare.com` tunnel.
The second argument selects a named tunnel: it is either the one-line base64
token from the Cloudflare dashboard or an absolute path to a file containing
it. The token is copied, parsed and wiped from RAM; the job reconnects with the
same credentials. The hostname (quick) or the named-tunnel mode is written to
the system log. Requests are proxied to `http://127.0.0.1:<port>`.

The inline token is visible in the shell history and the `job start` arguments.
Use the file form if that matters on the device.

## Requirements

- ESP32-S3 with PSRAM and Wi-Fi.
- Firmware with the appended `net.tls_connect_ca` ABI method and the `libc`,
  `memory`, `crypto`, `thread`, `net`, and (optionally) `log` services.
- The pinned Cloudflare Origin CA roots in `src/cloudflare_ca.h`.
- Named-tunnel tokens can be passed inline (visible in the command line) or
  read from an absolute file path.

## Build

```sh
python3 scripts/build_native_component.py \
  --manifest modules/cloudflared/module.toml \
  --cc ~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc \
  --mode external \
  --output build/cloudflared
```

The artifact is `solaros_cloudflared.job.elf`. The host-side protocol tests,
`scripts/minimal-e2e.sh` and `scripts/websocket-e2e.sh` live in this
directory; they are not part of the device ELF. Run both end-to-end scripts
against real quick tunnels:

```sh
./scripts/minimal-e2e.sh
./scripts/websocket-e2e.sh
```

The WebSocket test starts a local echo server and checks a `wss://` upgrade and
two echoed messages through the edge.

`scripts/package.sh` builds the ELF, lays it out as
`job/cloudflared/<version>/<sha256>.elf`, and emits a catalog entry with the
signed-catalog shape. Publishing still needs the OTA signing key and the
`solar-os.eu/ota/modules` catalog update; the private key is not in this
repository.

```sh
CC=~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc \
  OUT=dist/cloudflared ./scripts/package.sh
```

## Limits

- Request bodies are buffered and limited to **14 KiB**; larger requests get
  HTTP 413. This leaves headroom for the request line and headers in the 16 KiB
  HTTP/1 request buffer.


- HTTP and WebSocket. WebSocket upgrades are proxied full-duplex to the local
  origin after the `101` handshake.
- Request bodies are capped at 14 KiB (413 above that); origin responses at 256 KiB.
  each WebSocket stream has an 8 KiB outbound queue.
- A lost edge connection retries with exponential backoff (2 s to 30 s);
  quick tunnels can expire when the connector stays down for too long.
- A quick tunnel is public while the job runs. Do not expose authenticated
  surfaces without an additional access layer.
