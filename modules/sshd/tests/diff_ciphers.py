#!/usr/bin/env python3
"""Differential test of the sshd cipher primitives against Python
`cryptography` (an independent implementation).

    python diff_ciphers.py <test_chachapoly binary> <test_aes binary> [cases]

Each binary is driven through its "serve" mode (one operation per stdin
line). Needs the `cryptography` package, e.g. in a throwaway venv.
"""
import os
import random
import struct
import subprocess
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.poly1305 import Poly1305


def chacha_ref(key, counter, nonce, data):
    # cryptography's 16-byte ChaCha20 "nonce" is the raw state words 12..15:
    # LE64 block counter || 8-byte nonce gives the original DJB layout used by
    # chacha20-poly1305@openssh.com. cryptography >= 4x refuses to let the low
    # 32-bit counter word wrap, so the reference is computed in segments that
    # never cross a 2^32 block boundary; the carry into word 13 (and the wrap
    # of the whole 64-bit counter) is the layout's definition.
    out = b""
    while True:
        room = ((1 << 32) - (counter & 0xffffffff)) * 64
        part, data = data[:room], data[room:]
        enc = Cipher(algorithms.ChaCha20(key, struct.pack("<Q", counter) + nonce), None).encryptor()
        out += enc.update(part) + enc.finalize()
        if not data:
            return out
        counter = (counter + room // 64) % (1 << 64)


def poly_ref(key, data):
    return Poly1305.generate_tag(key, data)


def ssh_ref(key64, seqnr, buf):
    k_main, k_hdr = key64[:32], key64[32:]
    nonce = struct.pack(">Q", seqnr)
    poly_key = chacha_ref(k_main, 0, nonce, bytes(32))
    enc = chacha_ref(k_hdr, 0, nonce, buf[:4]) + chacha_ref(k_main, 1, nonce, buf[4:])
    return enc + poly_ref(poly_key, enc)


def aes_ctr_ref(key, counter, data):
    enc = Cipher(algorithms.AES(key), modes.CTR(counter)).encryptor()
    out = enc.update(data) + enc.finalize()
    new = (int.from_bytes(counter, "big") + len(data) // 16) % (1 << 128)
    return out, new.to_bytes(16, "big")


def hx(b):
    return b.hex() if b else "-"


def run(binary, lines):
    proc = subprocess.run([binary, "serve"], input="\n".join(lines) + "\n",
                          capture_output=True, text=True, check=True)
    return proc.stdout.splitlines()


def pick_counter(rng):
    choice = rng.randrange(5)
    if choice == 0:
        return (1 << 32) - rng.randrange(1, 40)  # carries into word 13 mid-message
    if choice == 1:
        return (1 << 64) - rng.randrange(1, 40)  # wraps the whole 64-bit counter
    if choice == 2:
        return rng.randrange(0, 4)
    return rng.getrandbits(64)


def main():
    chacha_bin, aes_bin = sys.argv[1], sys.argv[2]
    cases = int(sys.argv[3]) if len(sys.argv) > 3 else 250
    rng = random.Random(int.from_bytes(os.urandom(8), "little"))
    failures = 0

    # ChaCha20
    reqs, exp, crossed = [], [], 0
    for _ in range(cases):
        key, nonce = rng.randbytes(32), rng.randbytes(8)
        counter, data = pick_counter(rng), rng.randbytes(rng.randrange(0, 2001))
        ref = chacha_ref(key, counter, nonce, data)
        blocks = (len(data) + 63) // 64
        crossed += (counter & 0xffffffff) + blocks > (1 << 32)
        reqs.append(f"chacha {key.hex()} {counter} {nonce.hex()} {hx(data)}")
        exp.append(hx(ref))
    got = run(chacha_bin, reqs)
    bad = sum(1 for g, e in zip(got, exp) if g != e) + abs(len(got) - len(exp))
    print(f"chacha20: {len(exp)} cases ({crossed} cross a 2^32 block boundary), {bad} mismatches")
    failures += bad

    # Poly1305
    reqs, exp = [], []
    for i in range(cases):
        key, data = rng.randbytes(32), rng.randbytes(rng.randrange(0, 2001))
        if i % 10 == 0:
            data = b"\xff" * rng.randrange(0, 200)  # pushes h towards p
        reqs.append(f"poly {key.hex()} {hx(data)}")
        exp.append(poly_ref(key, data).hex())
    got = run(chacha_bin, reqs)
    bad = sum(1 for g, e in zip(got, exp) if g != e) + abs(len(got) - len(exp))
    print(f"poly1305: {len(exp)} cases, {bad} mismatches")
    failures += bad

    # chacha20-poly1305@openssh.com packets
    reqs, exp = [], []
    fixed = bytes(range(64)), 7, struct.pack(">I", 44) + bytes(0xa0 + i for i in range(48))
    print("ssh fixed vector (key 00..3f, seqnr 7):", ssh_ref(*fixed).hex())
    for i in range(cases):
        key, seq = rng.randbytes(64), rng.getrandbits(32)
        buf = (fixed[2] if i == 0 else rng.randbytes(4 + rng.randrange(0, 1500)))
        if i == 0:
            key, seq = fixed[0], fixed[1]
        reqs.append(f"ssh {key.hex()} {seq} {buf.hex()}")
        exp.append(ssh_ref(key, seq, buf).hex())
    got = run(chacha_bin, reqs)
    bad = sum(1 for g, e in zip(got, exp) if g != e) + abs(len(got) - len(exp))
    print(f"ssh chacha20-poly1305: {len(exp)} cases, {bad} mismatches")
    failures += bad

    # AES-CTR, 128/192/256-bit keys
    reqs, exp = [], []
    for i in range(cases * 2):
        key = rng.randbytes((16, 32, 24)[i % 3] if i % 7 else 16)
        c = rng.randrange(4)
        if c == 0:
            counter = b"\xff" * 16
        elif c == 1:
            counter = rng.randbytes(8) + b"\xff" * (8 - 1) + bytes([256 - rng.randrange(1, 30)])
        elif c == 2:
            counter = bytes(16 - 4) + rng.randbytes(4)
        else:
            counter = rng.randbytes(16)
        data = rng.randbytes(16 * rng.randrange(0, 126))
        out, new = aes_ctr_ref(key, counter, data) if counter != b"\xff" * 16 or len(data) <= 16 else (None, None)
        if out is None:
            # cryptography rejects counter wrap; build the reference from two runs.
            out = aes_ctr_ref(key, counter, data[:16])[0] + aes_ctr_ref(key, bytes(16), data[16:])[0]
            new = (len(data) // 16 - 1).to_bytes(16, "big")
        reqs.append(f"ctr {key.hex()} {counter.hex()} {hx(data)}")
        exp.append(f"{hx(out)} {new.hex()}")
    got = run(aes_bin, reqs)
    bad = sum(1 for g, e in zip(got, exp) if g != e) + abs(len(got) - len(exp))
    sizes = {16: 0, 24: 0, 32: 0}
    for r in reqs:
        sizes[len(r.split()[1]) // 2] += 1
    print(f"aes-ctr: {len(exp)} cases (128-bit {sizes[16]}, 192-bit {sizes[24]}, 256-bit {sizes[32]}), {bad} mismatches")
    failures += bad

    print("diff_ciphers:", "ok" if failures == 0 else f"{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
