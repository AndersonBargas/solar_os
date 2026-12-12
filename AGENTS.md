# AGENTS.md — solar CLI

This branch is the standalone, orphan `solar` branch. It contains only the
SolarOS developer/DevOps CLI. Do not rebase, merge or propose it upstream.

## Non-negotiables

- `go install .` from the branch root must produce the binary `solar`.
- Standard library only; no external Go modules without a concrete need.
- Keep the Go files at the root (`main.go`, `workflow.go`, `catalog.go`,
  `serve.go`, `firmware.go`, `doctor.go`, `elf.go`, `tunnel.go`, `key.go`,
  `release.go`, `clean.go`, `status.go`) and tests beside them.
- Never commit binaries, private keys, Cloudflare tokens, Wi-Fi credentials or
  `/flash/cf.token` contents.
- `catalog.sig` is base64 of an ECDSA P-256/SHA-256 signature over the exact
  `catalog.json` bytes; `catalog.sig.der` is the raw ASN.1 signature.
- The workflow input `ota_public_key` is base64-encoded PEM on one line, not
  multi-line PEM.
- `workflow_dispatch` requires the workflow file on the repository default
  branch; `--workflow-ref` points to the file, `--ref` points to the build.
- `catalog serve` is plain HTTP for a trusted LAN; never call it production.
- `catalog serve --elf`/`--package` is an in-memory convenience mode: it
  synthesizes or reads metadata, signs in memory and serves the original
  artifact directly. It must not create catalog/temp directories. Use
  `--package` when the real `catalog-entry.json` metadata matters.
- `flash` is destructive: require explicit `--image` and `--port`.

## Verify before committing

```sh
gofmt -l .
go vet ./...
go test ./...
go build -o /tmp/solar .
/tmp/solar version
/tmp/solar doctor
```

For catalog changes, also run the smoke test in `README.md` and verify the
signature with `openssl`.

## Change checklist

- New command: dispatch in `main.go`, usage line, focused file, README table,
  `--dry-run` if it shells out.
- New workflow input: add to this CLI's `workflow run` flags and the workflow
  YAML; keep `ota_public_key` base64.
- `catalog serve --module id=version=path` and `--watch` must stay entirely
  in-memory; `--watch` reacts to source metadata, not a filesystem watcher.
- `key generate` uses P-256 and must never print or commit private key material.
- `tunnel check` must never print the token; only the public tunnel ID.
- `clean` must stay dry-run unless `--force`; only touch named output dirs.
- New catalog field: preserve `schema_version: 3` unless the firmware parser is
  changed; test the signed bytes.
- Keep errors actionable and prefixed by `solar:` from `main`.

The full human/agent guide is in `README.md`.
