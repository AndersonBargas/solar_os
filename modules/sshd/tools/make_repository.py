#!/usr/bin/env python3
"""Build the sshd packages and lay them out as a signed PKG repository.

    tools/make_repository.py --solaros PATH --output DIR [--key PRIVATE.pem]

The result is a directory to serve over HTTP(S):

    DIR/<solaros-version>/catalog.json
    DIR/<solaros-version>/catalog.sig
    DIR/<solaros-version>/<type>/<id>/<version>/<sha256>.elf
    DIR/public.pem

On the device:

    pkg source http://HOST/ --key /path/to/public.pem
    pkg install sshd
    job start sshd

The signing key is an ECDSA P-256 private key in PEM form. Without --key a
development key is created next to the output directory and reused on later
runs; keep a real key somewhere safer. Needs Python 3.11+, the openssl
command and the Xtensa ESP32-S3 GCC that SolarOS itself is built with.
"""
import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1]
MANIFESTS = [MODULE / 'library' / 'module.toml', MODULE / 'module.toml']


def run(*command, **options):
    return subprocess.run([str(part) for part in command], check=True, **options)


def compiler(explicit):
    if explicit:
        return explicit
    found = shutil.which('xtensa-esp32s3-elf-gcc')
    if found:
        return found
    for candidate in sorted(Path.home().glob('.platformio/packages/toolchain-xtensa-esp-elf*/bin/xtensa-esp32s3-elf-gcc')):
        return candidate
    sys.exit('xtensa-esp32s3-elf-gcc not found; pass --cc')


def build(solaros, manifest, stage, cc):
    spec = tomllib.loads(manifest.read_text())
    output = stage / spec['id']
    shutil.rmtree(output, ignore_errors=True)
    output.mkdir(parents=True)
    run(sys.executable, solaros / 'scripts' / 'build_native_component.py', '--manifest', manifest,
        '--output', output, '--mode', 'external', '--cc', cc, stdout=subprocess.DEVNULL)
    return spec, output / spec['artifact']


def entry(spec, artifact, release):
    data = artifact.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    path = Path(spec['type']) / spec['id'] / spec['version'] / (digest + '.elf')
    (release / path).parent.mkdir(parents=True, exist_ok=True)
    (release / path).write_bytes(data)
    return {
        'type': spec['type'], 'id': spec['id'], 'name': spec['name'], 'version': spec['version'],
        'description': spec['description'], 'lifecycle_abi': spec['lifecycle_abi'],
        'minimum_host_api_size': spec['minimum_host_api_size'],
        'artifact': {'path': path.as_posix(), 'size': len(data), 'sha256': digest},
        'required_capabilities': spec.get('required_capabilities', []),
        'required_services': spec.get('required_services', []),
        'dependencies': spec.get('dependencies', []),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--solaros', type=Path, required=True, help='SolarOS source tree to build against')
    parser.add_argument('--output', type=Path, required=True, help='repository directory to create or update')
    parser.add_argument('--key', type=Path, help='ECDSA P-256 private key (PEM) that signs the catalog')
    parser.add_argument('--cc', help='Xtensa ESP32-S3 GCC (default: found on PATH or in PlatformIO)')
    args = parser.parse_args()

    solaros = args.solaros.resolve()
    version = (solaros / 'version.txt').read_text().strip()
    commit = subprocess.run(['git', '-C', str(solaros), 'rev-parse', 'HEAD'], capture_output=True, text=True)
    output = args.output.resolve()
    release = output / version
    shutil.rmtree(release, ignore_errors=True)
    release.mkdir(parents=True)

    key = args.key or output.with_name(output.name + '-signing-key.pem')
    if not key.exists():
        run('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', key)
        key.chmod(0o600)
        print('created signing key', key)
    run('openssl', 'ec', '-in', key, '-pubout', '-out', output / 'public.pem', stderr=subprocess.DEVNULL)

    stage = output.with_name(output.name + '-build')
    cc = compiler(args.cc)
    modules = [entry(*build(solaros, manifest, stage, cc), release) for manifest in MANIFESTS]
    shutil.rmtree(stage, ignore_errors=True)
    catalog = {
        'schema': 'solaros.module_catalog', 'schema_version': 3, 'project': 'SolarOS',
        'host': {'version': version, 'source_commit': commit.stdout.strip() or 'unknown',
                 'target': 'esp32s3', 'native_abi': 1},
        'modules': modules,
    }
    body = json.dumps(catalog, indent=1).encode()
    (release / 'catalog.json').write_bytes(body)
    signature = run('openssl', 'dgst', '-sha256', '-sign', key, release / 'catalog.json', capture_output=True).stdout
    (release / 'catalog.sig').write_text(base64.b64encode(signature).decode())

    for module in modules:
        print(f"{module['type']:8} {module['id']:10} {module['version']}  {module['artifact']['size']} bytes")
    print('repository', output, 'for SolarOS', version)
    print('public key', output / 'public.pem')


if __name__ == '__main__':
    main()
