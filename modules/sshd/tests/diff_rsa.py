#!/usr/bin/env python3
"""Differential test of sshc_rsa_verify_pkcs1 against OpenSSL / ssh-keygen.

Drives the CLI mode of the host test binary:
    test_rsa verify <nhex> <ehex> <256|512> <digesthex> <sighex>

    diff_rsa.py TEST_RSA_BINARY [--work DIR] [--messages N] [--wycheproof FILE...]

Random part: fresh throwaway keys of assorted sizes (generated into the work
directory, which defaults to a new temporary directory), random messages
signed with `openssl dgst -sha256|-sha512 -sign` (RSASSA-PKCS1-v1_5); each must
be accepted, and a mutated counterpart of each must be rejected. Every verdict
is also checked against an independent Python model (pow + canonical
EMSA-PKCS1-v1_5 comparison), and the unmutated cases against
`openssl dgst -verify`.

SSH part: an `ssh-keygen -t rsa -b 3072` key; n and e are parsed out of the
.pub blob (mpints with their leading zero byte) and must verify a signature
made by `openssl dgst -sign` with a PEM copy of the same private key
(`ssh-keygen -p -m PEM`).

Wycheproof part (optional): RSASSA-PKCS1-v1_5 verify vector files from
github.com/C2SP/wycheproof testvectors_v1. "valid" must be accepted, "invalid"
rejected, and "acceptable" (legacy lenient encodings) is REJECTED by design.

Only the Python standard library plus the openssl and ssh-keygen tools are used.
Exits non-zero on any mismatch.
"""
import argparse
import base64
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

LIBRESSL = "/usr/bin/openssl"  # genrsa honours odd bit sizes
OPENSSL = shutil.which("openssl", path="/opt/homebrew/bin:/usr/local/bin") or "openssl"

DIGEST_INFO = {
    256: bytes.fromhex("3031300d060960864801650304020105000420"),
    512: bytes.fromhex("3051300d060960864801650304020305000440"),
}


def run(args, **kw):
    return subprocess.run(args, capture_output=True, check=True, **kw).stdout


def hash_of(bits, data):
    return hashlib.sha256(data).digest() if bits == 256 else hashlib.sha512(data).digest()


def model(n, e, bits, digest, sig):
    """Reference verdict, written from the specification for comparison."""
    n_bytes = n.lstrip(b"\0")
    e_bytes = e.lstrip(b"\0")
    s_bytes = sig.lstrip(b"\0")
    if bits not in DIGEST_INFO or not n_bytes or not e_bytes or not s_bytes:
        return False
    nv, ev, sv = (int.from_bytes(x, "big") for x in (n_bytes, e_bytes, s_bytes))
    if not 2048 <= nv.bit_length() <= 4096 or nv % 2 == 0:
        return False
    if len(e_bytes) > 4 or ev % 2 == 0 or ev < 3:
        return False
    k = len(n_bytes)
    if len(s_bytes) > k or sv >= nv:
        return False
    t = DIGEST_INFO[bits] + digest
    em = b"\0\1" + b"\xff" * (k - 3 - len(t)) + b"\0" + t
    return pow(sv, ev, nv).to_bytes(k, "big") == em


class Runner:
    def __init__(self, binary):
        self.binary = binary
        self.mismatches = 0

    def verify(self, n, e, bits, digest, sig):
        r = subprocess.run([self.binary, "verify", n.hex(), e.hex(), str(bits), digest.hex(), sig.hex()],
                           capture_output=True, text=True)
        if r.returncode not in (0, 1) or r.stdout.strip() not in ("accept", "reject"):
            raise RuntimeError("test binary failed: rc=%d %s %s" % (r.returncode, r.stdout, r.stderr))
        return r.returncode == 0

    def check(self, label, expect, n, e, bits, digest, sig):
        got = self.verify(n, e, bits, digest, sig)
        ref = model(n, e, bits, digest, sig)
        if got != expect or ref != expect:
            self.mismatches += 1
            print("MISMATCH %s: expected %s, binary %s, model %s" % (label, expect, got, ref))
        return got


def key_public(path):
    n = int(run([OPENSSL, "rsa", "-in", path, "-noout", "-modulus"]).decode().strip().split("=")[1], 16)
    text = run([OPENSSL, "rsa", "-in", path, "-noout", "-text"]).decode()
    e = int(re.search(r"publicExponent: (\d+)", text).group(1))
    return n, e


def to_bytes(x):
    return x.to_bytes((x.bit_length() + 7) // 8, "big")


def mutate(rng, msg, n, e, bits, digest, sig):
    """Returns (description, n, e, bits, digest, sig) that must be rejected."""
    choice = rng.randrange(7)
    if choice == 0:
        b = bytearray(sig); i = rng.randrange(len(b)); b[i] ^= 1 << rng.randrange(8)
        return "sig bit %d" % i, n, e, bits, digest, bytes(b)
    if choice == 1:
        b = bytearray(digest); i = rng.randrange(len(b)); b[i] ^= 1 << rng.randrange(8)
        return "digest bit %d" % i, n, e, bits, bytes(b), sig
    if choice == 2:
        other = 512 if bits == 256 else 256
        return "hash swapped", n, e, other, hash_of(other, msg), sig
    if choice == 3:
        s = int.from_bytes(sig, "big") + int.from_bytes(n, "big")
        if s.bit_length() <= 8 * len(n.lstrip(b"\0")):
            return "sig + n", n, e, bits, digest, s.to_bytes(len(n.lstrip(b"\0")), "big")
        return "sig = n", n, e, bits, digest, n.lstrip(b"\0")
    if choice == 4:
        return "sig longer (appended byte)", n, e, bits, digest, sig + b"\0"
    if choice == 5:
        ev = int.from_bytes(e, "big")
        return "exponent + 2", n, to_bytes(ev + 2), bits, digest, sig
    b = bytearray(n); b[-1 - rng.randrange(4)] ^= 0x04
    return "modulus changed", bytes(b), e, bits, digest, sig


def random_part(runner, work, rng, messages):
    specs = [  # (tool, bits, extra args)
        (OPENSSL, 2048, []), (LIBRESSL, 2049, []), (LIBRESSL, 2075, []), (LIBRESSL, 2099, []),
        (OPENSSL, 3072, []), (OPENSSL, 4096, []), (LIBRESSL, 2048, ["-3"]),
    ]
    accepts = rejects = total = 0
    for idx, (tool, size, extra) in enumerate(specs):
        key = os.path.join(work, "rk%d.pem" % idx)
        pubkey = key + ".pub"
        run([tool, "genrsa"] + extra + ["-out", key, str(size)])
        run([OPENSSL, "rsa", "-in", key, "-pubout", "-out", pubkey])
        nv, ev = key_public(key)
        print("key %d: %d-bit modulus, e = %d (%s genrsa %s %d)" % (idx, nv.bit_length(), ev,
              os.path.basename(tool) if tool == OPENSSL else tool, " ".join(extra), size))
        for m in range(messages):
            msg = os.urandom(rng.randrange(0, 300))
            msg_path = os.path.join(work, "msg.bin")
            with open(msg_path, "wb") as f:
                f.write(msg)
            bits = rng.choice((256, 512))
            sig = run([OPENSSL, "dgst", "-sha%d" % bits, "-sign", key, msg_path])
            sig_path = os.path.join(work, "sig.bin")
            with open(sig_path, "wb") as f:
                f.write(sig)
            ossl = subprocess.run([OPENSSL, "dgst", "-sha%d" % bits, "-verify", pubkey, "-signature",
                                   sig_path, msg_path], capture_output=True).returncode == 0
            n = to_bytes(nv)
            if rng.random() < 0.5:
                n = b"\0" * rng.randrange(1, 4) + n  # mpint-style leading zeros
            e = to_bytes(ev)
            digest = hash_of(bits, msg)
            total += 1
            if not ossl:
                runner.mismatches += 1
                print("MISMATCH openssl refused its own signature")
            if runner.check("key %d msg %d valid" % (idx, m), True, n, e, bits, digest, sig):
                accepts += 1
            desc, *bad = mutate(rng, msg, n, e, bits, digest, sig)
            if not runner.check("key %d msg %d %s" % (idx, m, desc), False, *bad):
                rejects += 1
    print("random: %d cases, %d accepted (expected all), %d mutants rejected (expected all)" % (total, accepts, rejects))
    return total


def read_ssh_string(blob, off):
    size = int.from_bytes(blob[off:off + 4], "big")
    return blob[off + 4:off + 4 + size], off + 4 + size


def ssh_part(runner, work):
    key = os.path.join(work, "sshkey")
    run(["ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "", "-C", "diff_rsa", "-f", key])
    with open(key + ".pub") as f:
        fields = f.read().split()
    blob = base64.b64decode(fields[1])
    name, off = read_ssh_string(blob, 0)
    e, off = read_ssh_string(blob, off)
    n, off = read_ssh_string(blob, off)
    assert name == b"ssh-rsa" and off == len(blob), "unexpected .pub layout"
    pem = os.path.join(work, "sshkey_pem")
    shutil.copy(key, pem)
    os.chmod(pem, 0o600)
    run(["ssh-keygen", "-q", "-p", "-m", "PEM", "-N", "", "-P", "", "-f", pem])
    nv, ev = key_public(pem)
    assert int.from_bytes(n, "big") == nv and int.from_bytes(e, "big") == ev, "PEM copy is a different key"
    msg_path = os.path.join(work, "ssh_msg.bin")
    with open(msg_path, "wb") as f:
        f.write(os.urandom(200))
    with open(msg_path, "rb") as f:
        msg = f.read()
    ok = True
    for bits in (256, 512):
        sig = run([OPENSSL, "dgst", "-sha%d" % bits, "-sign", pem, msg_path])
        ok &= runner.check("ssh-rsa %d" % bits, True, n, e, bits, hash_of(bits, msg), sig)
        ok &= not runner.check("ssh-rsa %d other hash" % bits, False, n, e, 768 - bits,
                               hash_of(768 - bits, msg), sig)
    print("ssh: n is %d bytes in the mpint (leading zero %s), e = %s; %s" % (
        len(n), "present" if n[0] == 0 else "absent", e.hex(), "ok" if ok else "FAILED"))


def wycheproof_part(runner, files):
    grand = {}
    for path in files:
        with open(path) as f:
            data = json.load(f)
        counts = {}
        acceptable_flags = {}
        for group in data["testGroups"]:
            bits = {"SHA-256": 256, "SHA-512": 512}.get(group["sha"])
            if bits is None:
                continue
            n = bytes.fromhex(group["publicKey"]["modulus"])
            e = bytes.fromhex(group["publicKey"]["publicExponent"])
            for t in group["tests"]:
                msg, sig = bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"])
                digest = hash_of(bits, msg)
                # acceptable -> reject by policy; keys outside 2048..4096 bits -> reject.
                in_range = 2048 <= int.from_bytes(n, "big").bit_length() <= 4096
                expect = t["result"] == "valid" and in_range
                got = runner.verify(n, e, bits, digest, sig)
                ref = model(n, e, bits, digest, sig)
                key = (t["result"] + ("" if in_range else " (key size out of range)"),
                       "accepted" if got else "rejected")
                counts[key] = counts.get(key, 0) + 1
                if t["result"] == "acceptable":
                    for flag in t["flags"]:
                        acceptable_flags[flag] = acceptable_flags.get(flag, 0) + 1
                if got != expect or ref != got:
                    runner.mismatches += 1
                    print("MISMATCH %s tc %d (%s, %s): binary %s model %s" % (
                        os.path.basename(path), t["tcId"], t["result"], t["comment"], got, ref))
        print("wycheproof %s: %s%s" % (os.path.basename(path),
              ", ".join("%s %s %d" % (r, v, c) for (r, v), c in sorted(counts.items())),
              ("; acceptable flags: %s" % acceptable_flags) if acceptable_flags else ""))
        for k, v in counts.items():
            grand[k] = grand.get(k, 0) + v
    print("wycheproof total: %s" % ", ".join("%s %s %d" % (r, v, c) for (r, v), c in sorted(grand.items())))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--work", help="scratch directory for keys (default: new temporary directory)")
    ap.add_argument("--messages", type=int, default=10, help="messages per key")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--wycheproof", nargs="*", default=[])
    args = ap.parse_args()
    work = args.work or tempfile.mkdtemp(prefix="diff_rsa_")
    os.makedirs(work, exist_ok=True)
    seed = args.seed if args.seed is not None else random.randrange(1 << 30)
    print("work dir %s, seed %d, openssl %s" % (work, seed, run([OPENSSL, "version"]).decode().strip()))
    rng = random.Random(seed)
    runner = Runner(os.path.abspath(args.binary))
    random_part(runner, work, rng, args.messages)
    ssh_part(runner, work)
    if args.wycheproof:
        wycheproof_part(runner, args.wycheproof)
    print("mismatches: %d" % runner.mismatches)
    return 1 if runner.mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
