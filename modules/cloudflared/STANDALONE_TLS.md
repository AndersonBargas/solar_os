# Standalone TLS experiment

This branch investigates whether the existing SolarOS native ABI is sufficient
for an external cloudflared job with no Core, firmware or public-ABI changes.

## Design

The edge transport is implemented inside the module. It uses only:

- `net.tcp_connect`, `net.send`, `net.receive`, `net.channel_close`;
- `crypto.random` for the TLS entropy seed;
- `memory.alloc`/`memory.free` for the TLS context and record buffers;
- `time.now_us`/`time.sleep_ms` for deadlines and cancellation slices;
- `clock.epoch_ms` for certificate validity;
- the module's pinned Cloudflare Origin CA PEM.

The module does not call `net.tls_connect_ca`, does not import mbedTLS or any
firmware-private symbol, and the baseline firmware has no `tls_connect_ca`.

BearSSL 5b7f3d5b6915324b584da0769c2ca72d896344ee is vendored under `third_party/bearssl` (MIT). It is
built into a static archive by `scripts/build_bearssl.sh` and linked into the
ELF. BearSSL performs certificate-chain validation, hostname matching and
validity checks; `br_ssl_client_reset` supplies the SNI/certificate identity
independently of the TCP address.

## Measured ELF

The ELF was built against `e45beefe^` (the commit before the custom-CA ABI):

- artifact: `job/cloudflared/0.5.4/...elf`
- size: 202,080 bytes with the diagnostic TLS preflight (194,784 bytes without it)
- imports: `memcmp`, `memcpy`, `memmove`, `memset`, `strlen`,
  `solar_os_native_job_host_v1`
- `tls_connect_ca`: absent
- `mbedtls_*`: absent
- private firmware symbols: absent
- ABI lock/Core/firmware diff: absent

## Result

The baseline firmware (built from the same pre-ABI commit) loaded and registered
the ELF on QEMU. The quick-tunnel API reached
`api.trycloudflare.com` through the firmware's original `net.tls_connect`,
so the module and the public services are usable.

The BearSSL handshake to the Tunnel edge failed. OpenSSL on the same endpoint
shows the cause:

```text
openssl s_client -connect region1.v2.argotunnel.com:7844 \
  -servername h2.cftunnel.com -tls1_2
...
tlsv1 alert protocol version
```

The edge accepts TLS 1.3 (and returns a valid Cloudflare Origin CA
certificate), but rejects TLS 1.2. BearSSL implements TLS 1.2 only, so this
specific library cannot provide the transport. This is a protocol/library
limitation, not an ABI limitation: the raw TCP send/receive path and the
clock/crypto/memory services are sufficient.

## Consequence

A viable standalone implementation needs a TLS 1.3-capable library bundled in
the ELF, for example:

- **mbedTLS 3.6**: TLS 1.3, Apache-2.0, certificate validation and hostname
  checks. TLS 1.3 requires PSA crypto and substantially more code than
  BearSSL. Feasible in principle, but not implemented here.
- **wolfSSL**: TLS 1.3, GPLv2/commercial licensing; needs a license review.
- **BearSSL**: rejected because it cannot negotiate TLS 1.2 with this edge.

No insecure verification mode was added. The experiment deliberately stops at
the TLS-version blocker rather than disabling certificate validation.

## Test status

- QEMU baseline load/register: passed.
- Quick API TLS through the existing firmware service: passed.
- Embedded TLS handshake to the edge: failed at TLS version (TLS 1.3 required).
- Real ESP32-S3 hardware: pending.
- Invalid CA/hostname/expired certificate, reconnection and final performance:
  pending a TLS 1.3 implementation.

## Build

```sh
CC=~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-gcc \
AR=~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-ar \
OUT=dist/cloudflared ./scripts/package.sh
```

The vendor archive and build directory are generated and ignored.
