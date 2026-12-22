#!/usr/bin/env python3
"""Differential test of sshc_p256 against OpenSSL and a Python reference.

Usage:
    diff_p256.py TEST_BINARY [--count N] [--seed S] [--tmp DIR] [--openssl PATH]
                 [--wycheproof-ecdsa FILE] [--wycheproof-ecdh FILE]

TEST_BINARY is the host build of test_p256.c; it is driven through its
`batch` mode (one request per stdin line, one answer per stdout line).

For N random private keys (plus edge-case scalars) this checks:
  * the public key against OpenSSL and against the Python reference;
  * the ECDH shared secret against `openssl pkeyutl -derive`;
  * our signature: accepted by OpenSSL, and bit-identical to a Python
    RFC 6979 (HMAC-SHA-256) implementation;
  * OpenSSL's signature: accepted by us, rejected once tampered with.

With --wycheproof-* it also runs the given Wycheproof v1 vector files
(ecdsa_secp256r1_sha256_p1363_test.json, ecdh_secp256r1_ecpoint_test.json).

Standard library only. Exits non-zero on any mismatch.
"""
import argparse
import hashlib
import hmac
import json
import os
import random
import subprocess
import sys
import tempfile

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)

SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


# ---- Python reference (affine, variable time) -------------------------------

def ec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def ec_mul(k, point):
    result = None
    while k:
        if k & 1:
            result = ec_add(result, point)
        point = ec_add(point, point)
        k >>= 1
    return result


def encode_point(point):
    return b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def digest_to_int(digest):
    return int.from_bytes(digest[:32], "big")


def rfc6979_sign(secret, digest):
    """ECDSA with the RFC 6979 nonce, HMAC-SHA-256 whatever the digest size."""
    x = secret.to_bytes(32, "big")
    e = digest_to_int(digest) % N
    h = e.to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        nonce = int.from_bytes(v, "big")
        if 1 <= nonce < N:
            r = ec_mul(nonce, G)[0] % N
            s = pow(nonce, -1, N) * (e + r * secret) % N
            if r and s:
                return r, s
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


# ---- DER helpers -------------------------------------------------------------

def der_private(secret):
    return (bytes.fromhex("30310201010420") + secret.to_bytes(32, "big") +
            bytes.fromhex("a00a06082a8648ce3d030107"))


def der_integer(value):
    body = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return b"\x02" + bytes([len(body)]) + body


def der_signature(r, s):
    body = der_integer(r) + der_integer(s)
    return b"\x30" + bytes([len(body)]) + body


def parse_der_signature(der):
    assert der[0] == 0x30 and der[1] == len(der) - 2 and der[2] == 0x02
    r_len = der[3]
    r = int.from_bytes(der[4:4 + r_len], "big")
    rest = der[4 + r_len:]
    assert rest[0] == 0x02 and rest[1] == len(rest) - 2
    return r, int.from_bytes(rest[2:], "big")


# ---- Drivers -----------------------------------------------------------------

class OpenSSL:
    def __init__(self, path, tmp):
        self.path, self.tmp, self.serial = path, tmp, 0

    def file(self, data):
        self.serial += 1
        name = os.path.join(self.tmp, "f%d.bin" % self.serial)
        with open(name, "wb") as handle:
            handle.write(data)
        return name

    def run(self, *args):
        return subprocess.run([self.path] + list(args), capture_output=True)

    def public(self, secret):
        out = self.run("pkey", "-inform", "DER", "-in", self.file(der_private(secret)),
                       "-pubout", "-outform", "DER")
        if out.returncode != 0 or not out.stdout.startswith(SPKI_PREFIX):
            raise RuntimeError("openssl pkey failed: %r" % out.stderr)
        return out.stdout[len(SPKI_PREFIX):]

    def derive(self, secret, peer):
        out = self.run("pkeyutl", "-derive", "-keyform", "DER", "-inkey", self.file(der_private(secret)),
                       "-peerform", "DER", "-peerkey", self.file(SPKI_PREFIX + peer))
        if out.returncode != 0 or len(out.stdout) != 32:
            raise RuntimeError("openssl derive failed: %r" % out.stderr)
        return out.stdout

    def sign(self, secret, digest):
        out = self.run("pkeyutl", "-sign", "-keyform", "DER", "-inkey", self.file(der_private(secret)),
                       "-in", self.file(digest))
        if out.returncode != 0:
            raise RuntimeError("openssl sign failed: %r" % out.stderr)
        return parse_der_signature(out.stdout)

    def verify(self, r, s, public, digest):
        out = self.run("pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",
                       self.file(SPKI_PREFIX + public), "-in", self.file(digest),
                       "-sigfile", self.file(der_signature(r, s)))
        return out.returncode == 0 and b"Verified Successfully" in out.stdout


def batch(binary, requests):
    """Send request lines to `binary batch`; return one answer per request."""
    if not requests:
        return []
    out = subprocess.run([binary, "batch"], input="".join(line + "\n" for line in requests),
                         capture_output=True, text=True)
    answers = out.stdout.split("\n")[:-1]
    if out.returncode != 0 or len(answers) != len(requests):
        raise RuntimeError("batch mode failed (rc %d, %d answers for %d requests): %s"
                           % (out.returncode, len(answers), len(requests), out.stderr[-2000:]))
    return answers


def hx(value):
    return value.hex() if isinstance(value, (bytes, bytearray)) else "%064x" % value


class Tally:
    def __init__(self):
        self.checks, self.failures = {}, 0

    def check(self, group, condition, detail=""):
        passed, total = self.checks.get(group, (0, 0))
        self.checks[group] = (passed + bool(condition), total + 1)
        if not condition:
            self.failures += 1
            if self.failures <= 20:
                print("MISMATCH [%s] %s" % (group, detail))

    def report(self):
        for group, (passed, total) in self.checks.items():
            print("  %-46s %d/%d" % (group, passed, total))


# ---- Random differential -----------------------------------------------------

EDGE_SCALARS = (list(range(1, 21)) + [N - i for i in range(1, 21)] +
                [112233445566778899, 112233445566778899112233445566778899,
                 (N - 1) // 2, (N + 1) // 2, (N - 1) // 2 - 1, (N + 1) // 2 + 1,
                 2**255, 2**255 - 1, 2**255 + 1, 2**128, 2**128 - 1, 2**192 + 2**64 + 1,
                 int("f" * 63 + "0", 16) % N, int("8" * 64, 16), int("7" * 64, 16), int("1" * 64, 16)])


def random_differential(binary, openssl, count, seed, tally):
    rng = random.Random(seed)
    secrets = EDGE_SCALARS + [rng.randrange(1, N) for _ in range(count)]
    peers = [rng.randrange(1, N) for _ in secrets]
    sizes = [32, 32, 32, 32, 20, 28, 48, 64, 1, 33]
    digests = [rng.randbytes(sizes[i % len(sizes)]) for i in range(len(secrets))]
    digests[0], digests[1], digests[2] = b"\x00" * 32, b"\xff" * 32, N.to_bytes(32, "big")

    publics = [openssl.public(secret) for secret in secrets]
    peer_publics = [openssl.public(secret) for secret in peers]

    ours = batch(binary, ["pub " + hx(secret) for secret in secrets])
    for secret, expected, got in zip(secrets, publics, ours):
        tally.check("public key == OpenSSL", got == expected.hex(), "k=%x" % secret)
        tally.check("public key == Python reference", got == encode_point(ec_mul(secret, G)).hex(),
                    "k=%x" % secret)

    ours = batch(binary, ["shared %s %s" % (hx(secret), peer.hex())
                          for secret, peer in zip(secrets, peer_publics)])
    for secret, peer, got in zip(secrets, peer_publics, ours):
        tally.check("ECDH shared secret == OpenSSL", got == openssl.derive(secret, peer).hex(),
                    "k=%x peer=%s" % (secret, peer.hex()))

    ours = batch(binary, ["sign %s %s" % (hx(secret), digest.hex())
                          for secret, digest in zip(secrets, digests)])
    requests = []
    for secret, public, digest, got in zip(secrets, publics, digests, ours):
        detail = "k=%x digest=%s got=%s" % (secret, digest.hex(), got)
        if len(got) != 128:
            tally.check("our signature well formed", False, detail)
            continue
        r, s = int(got[:64], 16), int(got[64:], 16)
        tally.check("our signature == Python RFC 6979", (r, s) == rfc6979_sign(secret, digest), detail)
        tally.check("our signature accepted by OpenSSL", openssl.verify(r, s, public, digest), detail)
        requests.append("verify %s %s %s %s" % (hx(r), hx(s), public.hex(), digest.hex()))
    for got in batch(binary, requests):
        tally.check("our signature accepted by us", got == "ok")

    requests, expected = [], []
    for secret, public, digest in zip(secrets, publics, digests):
        r, s = openssl.sign(secret, digest)
        flipped = bytearray(digest)
        flipped[rng.randrange(min(len(digest), 32))] ^= 1 << rng.randrange(8)
        for case, want in (((r, s, digest), "ok"), ((r ^ (1 << rng.randrange(256)), s, digest), "fail"),
                           ((r, s ^ (1 << rng.randrange(256)), digest), "fail"),
                           ((r, N - s, digest), "ok"), ((r, s, bytes(flipped)), "fail")):
            requests.append("verify %s %s %s %s" % (hx(case[0] % 2**256), hx(case[1]), public.hex(), case[2].hex()))
            expected.append(want)
    answers = batch(binary, requests)
    for index, (got, want) in enumerate(zip(answers, expected)):
        group = ("OpenSSL signature accepted by us", "flipped r rejected", "flipped s rejected",
                 "OpenSSL signature with n - s accepted", "flipped digest rejected")[index % 5]
        tally.check(group, got == want, requests[index])


# ---- Wycheproof --------------------------------------------------------------

def wycheproof_ecdsa(binary, path, tally):
    with open(path) as handle:
        data = json.load(handle)
    requests, cases = [], []
    for group in data["testGroups"]:
        public = group["publicKey"]["uncompressed"]
        for test in group["tests"]:
            signature = bytes.fromhex(test["sig"])
            digest = hashlib.sha256(bytes.fromhex(test["msg"])).digest()
            if len(signature) != 64 or len(public) != 130:
                # Not expressible through the fixed-size API: the caller's
                # parser rejects it before this unit is reached.
                cases.append((test, "fail"))
                requests.append(None)
            else:
                cases.append((test, None))
                requests.append("verify %s %s %s %s" % (signature[:32].hex(), signature[32:].hex(),
                                                         public, digest.hex()))
    answers = iter(batch(binary, [request for request in requests if request]))
    counts = {"valid": [0, 0], "invalid": [0, 0], "acceptable": [0, 0]}
    for (test, forced), request in zip(cases, requests):
        got = forced if request is None else next(answers)
        result = test["result"]
        counts[result][0 if got == "ok" else 1] += 1
        if result != "acceptable":
            tally.check("Wycheproof ECDSA %s" % result, (got == "ok") == (result == "valid"),
                        "tcId %d: %s %s" % (test["tcId"], test["comment"], test.get("flags")))
        else:
            print("  note: ECDSA tcId %d acceptable -> %s (%s)" % (test["tcId"], got, test.get("flags")))
    print("  Wycheproof ECDSA [accepted, rejected] by expected result:", counts)


def wycheproof_ecdh(binary, path, tally):
    with open(path) as handle:
        data = json.load(handle)
    requests, cases = [], []
    for group in data["testGroups"]:
        for test in group["tests"]:
            private = int(test["private"], 16)
            public = test["public"]
            cases.append(test)
            if len(public) != 130 or not 0 <= private < 2**256:
                requests.append(None)   # compressed or malformed: cannot reach the API
            else:
                requests.append("shared %s %s" % (hx(private), public))
    answers = iter(batch(binary, [request for request in requests if request]))
    counts = {"valid": [0, 0], "invalid": [0, 0], "acceptable": [0, 0]}
    for test, request in zip(cases, requests):
        got = "fail" if request is None else next(answers)
        result = test["result"]
        counts[result][1 if got == "fail" else 0] += 1
        detail = "tcId %d: %s %s got %s" % (test["tcId"], test["comment"], test.get("flags"), got)
        if result == "valid":
            tally.check("Wycheproof ECDH valid", got == test["shared"], detail)
        elif result == "invalid":
            tally.check("Wycheproof ECDH invalid", got == "fail", detail)
        else:
            tally.check("Wycheproof ECDH acceptable (reject or exact)", got in ("fail", test["shared"]), detail)
            print("  note: ECDH " + detail)
    print("  Wycheproof ECDH [computed, rejected] by expected result:", counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary")
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--seed", type=int, default=20261222)
    parser.add_argument("--tmp", help="directory for temporary key files (default: a fresh temp dir)")
    parser.add_argument("--openssl", help="openssl binary (default: Homebrew's, then the system's)")
    parser.add_argument("--wycheproof-ecdsa")
    parser.add_argument("--wycheproof-ecdh")
    args = parser.parse_args()

    candidates = [args.openssl] if args.openssl else ["/opt/homebrew/bin/openssl", "/usr/bin/openssl", "openssl"]
    openssl_path = None
    for candidate in candidates:
        try:
            version = subprocess.run([candidate, "version"], capture_output=True, text=True)
        except OSError:
            continue
        if version.returncode == 0:
            openssl_path = candidate
            print("using %s: %s" % (candidate, version.stdout.strip()))
            break
    if openssl_path is None:
        print("no usable openssl found")
        return 2

    tally = Tally()
    with tempfile.TemporaryDirectory(dir=args.tmp) as tmp:
        random_differential(args.binary, OpenSSL(openssl_path, tmp), args.count, args.seed, tally)
    if args.wycheproof_ecdsa:
        wycheproof_ecdsa(args.binary, args.wycheproof_ecdsa, tally)
    if args.wycheproof_ecdh:
        wycheproof_ecdh(args.binary, args.wycheproof_ecdh, tally)
    tally.report()
    if tally.failures:
        print("diff_p256: %d mismatch(es)" % tally.failures)
        return 1
    print("diff_p256: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
