#!/usr/bin/env python3
"""Differential tests for sshc_25519.c, driving the batch mode of test_25519.

  diff_25519.py --bin <test_25519> openssl [--count N] [--seed S] [--openssl PATH]
      Random Ed25519 keys/messages and X25519 exchanges against the OpenSSL
      command line (3.0 or later; LibreSSL will not do). Both directions:
      our signatures verified by OpenSSL, OpenSSL's verified by us, plus byte
      equality (Ed25519 is deterministic) and agreement on tampered inputs.

  diff_25519.py --bin <test_25519> wycheproof <ed25519_test.json> <x25519_test.json>
      Project Wycheproof vectors (github.com/C2SP/wycheproof, testvectors_v1).
      The JSON files are not kept in this repository.

Exit status: 0 all agreed, 1 a mismatch, 77 skipped (no usable OpenSSL).
Only the Python standard library is used.
"""
import argparse
import json
import os
import random
import subprocess
import sys
import tempfile

ED_PRIVATE = bytes.fromhex("302e020100300506032b657004220420")
ED_PUBLIC = bytes.fromhex("302a300506032b6570032100")
X_PRIVATE = bytes.fromhex("302e020100300506032b656e04220420")
X_PUBLIC = bytes.fromhex("302a300506032b656e032100")


class Ours:
    """One long-lived `test_25519 batch` process."""

    def __init__(self, path):
        self.process = subprocess.Popen([path, "batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, *fields):
        words = [f if isinstance(f, str) else (f.hex() or "-") for f in fields]
        self.process.stdin.write(" ".join(words) + "\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline().strip()
        if not answer or answer == "error":
            raise RuntimeError("test_25519 rejected: " + " ".join(words)[:200])
        return answer

    def close(self):
        self.process.stdin.close()
        self.process.wait()


class OpenSSL:
    def __init__(self, path, directory):
        self.path, self.directory, self.calls = path, directory, 0

    def file(self, name, data):
        path = os.path.join(self.directory, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def run(self, *arguments):
        self.calls += 1
        return subprocess.run([self.path, *arguments], capture_output=True)

    def public(self, prefix, private):
        key = self.file("private.der", prefix + private)
        result = self.run("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER")
        if result.returncode != 0 or len(result.stdout) != 44:
            raise RuntimeError("openssl pkey failed: " + result.stderr.decode(errors="replace"))
        return result.stdout[-32:]

    def sign(self, seed, message):
        key = self.file("private.der", ED_PRIVATE + seed)
        data = self.file("message.bin", message)
        out = os.path.join(self.directory, "signature.bin")
        result = self.run("pkeyutl", "-sign", "-inkey", key, "-keyform", "DER", "-rawin", "-in", data, "-out", out)
        if result.returncode != 0:
            raise RuntimeError("openssl sign failed: " + result.stderr.decode(errors="replace"))
        with open(out, "rb") as handle:
            return handle.read()

    def verify(self, public, message, signature):
        key = self.file("public.der", ED_PUBLIC + public)
        data = self.file("message.bin", message)
        sig = self.file("signature.bin", signature)
        result = self.run("pkeyutl", "-verify", "-pubin", "-inkey", key, "-keyform", "DER", "-rawin",
                          "-in", data, "-sigfile", sig)
        return result.returncode == 0

    def derive(self, private, peer):
        key = self.file("private.der", X_PRIVATE + private)
        other = self.file("peer.der", X_PUBLIC + peer)
        out = os.path.join(self.directory, "shared.bin")
        result = self.run("pkeyutl", "-derive", "-inkey", key, "-keyform", "DER", "-peerkey", other,
                          "-peerform", "DER", "-out", out)
        if result.returncode != 0:
            return None
        with open(out, "rb") as handle:
            return handle.read()


def find_openssl(explicit):
    candidates = [explicit] if explicit else [os.environ.get("OPENSSL"), "/opt/homebrew/bin/openssl",
                                              "/usr/local/bin/openssl", "openssl"]
    seen = []
    for candidate in candidates:
        if not candidate:
            continue
        try:
            version = subprocess.run([candidate, "version"], capture_output=True, text=True).stdout.strip()
        except OSError:
            continue
        seen.append("%s: %s" % (candidate, version))
        words = version.split()
        if len(words) >= 2 and words[0] == "OpenSSL" and int(words[1].split(".")[0]) >= 3:
            return candidate, version, seen
    return None, None, seen


def run_openssl(ours, arguments):
    path, version, seen = find_openssl(arguments.openssl)
    if not path:
        print("SKIPPED: no OpenSSL 3 or later found (%s)" % ("; ".join(seen) or "none on this machine"))
        return 77
    seed = arguments.seed if arguments.seed is not None else int.from_bytes(os.urandom(8), "big")
    rng = random.Random(seed)
    print("using %s (%s), seed %d" % (path, version, seed))
    failures = 0

    def check(condition, what, *context):
        nonlocal failures
        if not condition:
            failures += 1
            print("MISMATCH %s: %s" % (what, " ".join(c.hex() if isinstance(c, bytes) else str(c) for c in context)))

    with tempfile.TemporaryDirectory() as directory:
        ssl = OpenSSL(path, directory)
        tampered = 0
        for index in range(arguments.count):
            seed_bytes = rng.randbytes(32)
            message = rng.randbytes(0 if index == 0 else rng.choice([1, 32, 111, 112, 127, 128, 129, rng.randrange(600)]))
            public_hex, signature_hex = ours.ask("sign", seed_bytes, message).split()
            public, signature = bytes.fromhex(public_hex), bytes.fromhex(signature_hex)
            check(ours.ask("edpub", seed_bytes) == public_hex, "edpub vs sign", seed_bytes)
            check(ssl.public(ED_PRIVATE, seed_bytes) == public, "ed25519 public key", seed_bytes)
            theirs = ssl.sign(seed_bytes, message)
            check(theirs == signature, "ed25519 signature bytes", seed_bytes, message)
            check(ssl.verify(public, message, signature), "openssl rejects our signature", seed_bytes, message)
            check(ours.ask("verify", public, message, theirs) == "ok", "we reject openssl's signature", seed_bytes, message)
            # One tampered input per round: both sides must still agree (and reject).
            bad_public, bad_message, bad_signature = bytearray(public), bytearray(message), bytearray(signature)
            target = rng.choice([bad_public, bad_signature, bad_signature] + ([bad_message] if message else []))
            target[rng.randrange(len(target))] ^= 1 << rng.randrange(8)
            mine = ours.ask("verify", bytes(bad_public), bytes(bad_message), bytes(bad_signature)) == "ok"
            reference = ssl.verify(bytes(bad_public), bytes(bad_message), bytes(bad_signature))
            check(mine == reference and not mine, "tampered verification", seed_bytes, message,
                  bytes(bad_public), bytes(bad_signature))
            tampered += 1
        print("ed25519: %d keys/messages: public key, signature bytes, verification both ways; "
              "%d tampered cases rejected by both" % (arguments.count, tampered))

        for index in range(arguments.count):
            a, b = rng.randbytes(32), rng.randbytes(32)
            public_a, public_b = bytes.fromhex(ours.ask("xpub", a)), bytes.fromhex(ours.ask("xpub", b))
            check(ssl.public(X_PRIVATE, a) == public_a, "x25519 public key", a)
            check(ssl.public(X_PRIVATE, b) == public_b, "x25519 public key", b)
            shared = ssl.derive(a, public_b)
            check(shared is not None and ours.ask("x25519", a, public_b) == shared.hex(), "x25519 shared (a, B)", a, b)
            check(shared is not None and ours.ask("x25519", b, public_a) == shared.hex(), "x25519 shared (b, A)", a, b)
            # An arbitrary 32-byte string as the peer value (may lie on the twist).
            peer = rng.randbytes(32)
            shared = ssl.derive(a, peer)
            mine = ours.ask("x25519", a, peer)
            check(mine == (shared.hex() if shared is not None else "zero"), "x25519 arbitrary peer", a, peer)
        print("x25519: %d exchanges: public keys, shared secret both ways, arbitrary peer value" % arguments.count)
        print("openssl invocations: %d" % ssl.calls)
    print("openssl differential: %s" % ("ok" if failures == 0 else "%d MISMATCHES" % failures))
    return 1 if failures else 0


def run_wycheproof(ours, arguments):
    failures = 0
    with open(arguments.ed25519, "r", encoding="utf-8") as handle:
        document = json.load(handle)
    counts = {}
    for group in document["testGroups"]:
        public = group["publicKey"]["pk"]
        for test in group["tests"]:
            got = ours.ask("verify", public, test["msg"] or "-", test["sig"] or "-")
            expected = {"valid": "ok", "invalid": "fail"}.get(test["result"])
            key = (test["result"], got)
            counts[key] = counts.get(key, 0) + 1
            if expected is not None and got != expected:
                failures += 1
                print("MISMATCH ed25519 tcId %d (%s, %s): got %s" % (test["tcId"], test["result"], ",".join(test["flags"]), got))
    total = sum(counts.values())
    print("wycheproof ed25519 verify: %d tests (file says %d): %s" % (
        total, document["numberOfTests"], ", ".join("%s->%s: %d" % (k[0], k[1], v) for k, v in sorted(counts.items()))))

    with open(arguments.x25519, "r", encoding="utf-8") as handle:
        document = json.load(handle)
    counts, zero_cases, before = {}, 0, failures
    for group in document["testGroups"]:
        for test in group["tests"]:
            got = ours.ask("x25519", test["private"], test["public"])
            is_zero = int(test["shared"], 16) == 0
            expected = "zero" if is_zero else test["shared"]
            zero_cases += is_zero
            agreed = got == expected
            key = (test["result"], "match" if agreed else "MISMATCH")
            counts[key] = counts.get(key, 0) + 1
            if "ZeroSharedSecret" in test["flags"] and not is_zero:
                agreed = False
            if not agreed:
                failures += 1
                print("MISMATCH x25519 tcId %d (%s, %s): got %s" % (test["tcId"], test["result"], ",".join(test["flags"]), got))
    total = sum(counts.values())
    print("wycheproof x25519: %d tests (file says %d): %s; %d all-zero results reported as failure" % (
        total, document["numberOfTests"], ", ".join("%s %s: %d" % (k[0], k[1], v) for k, v in sorted(counts.items())),
        zero_cases))
    print("wycheproof: %s" % ("ok" if failures == 0 else "%d MISMATCHES" % failures))
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", required=True, help="path of the built test_25519 program")
    modes = parser.add_subparsers(dest="mode", required=True)
    ssl = modes.add_parser("openssl")
    ssl.add_argument("--count", type=int, default=200)
    ssl.add_argument("--seed", type=int)
    ssl.add_argument("--openssl")
    wyche = modes.add_parser("wycheproof")
    wyche.add_argument("ed25519")
    wyche.add_argument("x25519")
    arguments = parser.parse_args()
    ours = Ours(arguments.bin)
    try:
        return run_openssl(ours, arguments) if arguments.mode == "openssl" else run_wycheproof(ours, arguments)
    finally:
        ours.close()


if __name__ == "__main__":
    sys.exit(main())
