#!/bin/bash
set -euo pipefail

cd /app

python3 - <<'PY'
import base64
import dis
import marshal
import types
import zlib
from pathlib import Path

key = b"terminus-xor-key-v2:braid-lattice"

for name in ("func", "func2", "func3", "func4", "func5"):
    blob = Path(f"/app/{name}.serialized").read_text().strip()
    packed = zlib.decompress(base64.b64decode(blob))
    raw = bytes(b ^ key[i % len(key)] for i, b in enumerate(packed))
    code = marshal.loads(raw)
    Path(f"/app/_oracle_{name}.dis").write_text(dis.Bytecode(code).dis())
    fn = types.FunctionType(code, {})
    samples = ["", "abc", "hello world", "unicode-lambda", "0123456789"]
    Path(f"/app/_oracle_{name}.samples").write_text(
        "\n".join(f"{sample!r} -> {fn(sample)!r}" for sample in samples)
    )
PY

cat > /app/decompiled.py <<'PY'
def func(s: str) -> str:
    data = s.encode("utf-8", errors="strict")

    def rot(x: int, r: int) -> int:
        r &= 63
        return ((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF

    tape = (
        0x243F6A8885A308D3, 0x13198A2E03707344, 0xA4093822299F31D0,
        0x082EFA98EC4E6C89, 0x452821E638D01377, 0xBE5466CF34E90C6C,
        0xC0AC29B7C97C50DD, 0x3F84D5B5B5470917, 0x9216D5D98979FB1B,
        0xD1310BA698DFB5AC, 0x2FFD72DBD01ADFB7, 0xB8E1AFED6A267E96,
        0xBA7C9045F12C7F99, 0x24A19947B3916CF7, 0x0801F2E2858EFC16,
        0x636920D871574E69, 0xA458FEA3F4933D7E, 0x0D95748F728EB658,
        0x718BCD5882154AEE, 0x7B54A41DC25A59B5, 0x9C30D5392AF26013,
        0xC5D1B023286085F0, 0xCA417918B8DB38EF, 0x8E79DCB0603A180E,
    )
    a = (0x6A09E667F3BCC909 ^ len(data)) & 0xFFFFFFFFFFFFFFFF
    b = (0xBB67AE8584CAA73B + len(data) * 0x9E3779B185EBCA87) & 0xFFFFFFFFFFFFFFFF
    c = 0x3C6EF372FE94F82B
    for i, byte in enumerate(data):
        k = tape[(byte + i + (a & 7)) % len(tape)]
        a = (a + k + byte * 0x100000001B3 + i) & 0xFFFFFFFFFFFFFFFF
        a = rot(a, (byte ^ i) & 63) ^ b
        b = (b + rot(c ^ k, (i * 11 + byte) & 63)) & 0xFFFFFFFFFFFFFFFF
        b = (b * 0xD6E8FEB86659FD93) & 0xFFFFFFFFFFFFFFFF
        c ^= (a + b + tape[(byte ^ i) % len(tape)]) & 0xFFFFFFFFFFFFFFFF
        c = rot(c, 23) ^ ((byte + 1) * 0x94D049BB133111EB & 0xFFFFFFFFFFFFFFFF)
    words = [
        (a ^ rot(b, 17) ^ 0xA5A5A5A5A5A5A5A5) & 0xFFFFFFFFFFFFFFFF,
        (b + rot(c, 31) + 0x3C79AC492BA7B653) & 0xFFFFFFFFFFFFFFFF,
        (c ^ rot(a, 43) ^ 0x1C69B3F74AC4AE35) & 0xFFFFFFFFFFFFFFFF,
    ]
    blob = b"".join(x.to_bytes(8, "big") for x in words)
    alpha = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    acc = 0
    bits = 0
    out = []
    for item in blob:
        acc = (acc << 8) | item
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(alpha[(acc >> bits) & 31])
    if bits:
        out.append(alpha[(acc << (5 - bits)) & 31])
    return bytes(out).decode("ascii")


def func2(s: str) -> str:
    data = s.encode("utf-8", errors="strict")

    def rot(x: int, r: int) -> int:
        r &= 63
        return ((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF

    left = 0x0123456789ABCDEF ^ (len(data) << 7)
    right = 0xF096A5B4C3B2E187
    carry = 0xC2B2AE3D27D4EB4F
    for i, byte in enumerate(reversed(data)):
        j = len(data) - 1 - i
        mix = ((byte + 17) * (j + 3) * 0x9E3779B185EBCA87) & 0xFFFFFFFFFFFFFFFF
        left = (left ^ mix ^ rot(right, (byte + j) & 63)) & 0xFFFFFFFFFFFFFFFF
        left = (left * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF
        right = (right + rot(left ^ carry, (i * 5 + byte) & 63) + j) & 0xFFFFFFFFFFFFFFFF
        carry ^= (right + mix + rot(carry, 9)) & 0xFFFFFFFFFFFFFFFF
    blob = left.to_bytes(8, "little") + right.to_bytes(8, "little") + carry.to_bytes(8, "little")
    alphabet = "0123456789abcdef"
    chars = []
    for idx, byte in enumerate(blob):
        hi = ((byte >> 4) + idx + (left & 3)) & 15
        lo = ((byte & 15) ^ ((idx * 7 + len(data)) & 15)) & 15
        chars.append(alphabet[hi])
        chars.append(alphabet[lo])
    return "".join(chars)


def func3(s: str) -> str:
    data = [ord(ch) for ch in s]

    def rot(x: int, r: int) -> int:
        r &= 63
        return ((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF

    p = 0xD1B54A32D192ED03
    q = 0xABC98388FB8FAC03 ^ len(data)
    for i, cp in enumerate(data):
        v = cp + 0x9E3779B9 + (i << 6) + (i >> 2)
        p = (p + v * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        p ^= rot(p, (cp + i) & 63)
        q = (q ^ (p + rot(v & 0xFFFFFFFFFFFFFFFF, i + cp))) & 0xFFFFFFFFFFFFFFFF
        q = (q * 0x94D049BB133111EB + 0x632BE59BD9B4E019) & 0xFFFFFFFFFFFFFFFF
    n = ((p << 64) | q) ^ (len(data) * 0x100000001B3)
    alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    if n == 0:
        return "1"
    out = []
    while n:
        n, rem = divmod(n, 58)
        out.append(alphabet[rem])
    out.reverse()
    return bytes(out).decode("ascii")


def func4(s: str) -> str:
    data = s.encode("utf-8", errors="strict")
    table = (
        0x0F, 0x23, 0x91, 0xC7, 0x5D, 0x68, 0xB4, 0xE2,
        0x39, 0xA8, 0x76, 0x14, 0xD0, 0x4B, 0xFE, 0x82,
    )
    state = [
        0x42, 0x17, 0xA9, 0x5C, 0xE3, 0x08, 0x71, 0xD6,
        0x2B, 0x94, 0xCF, 0x30, 0x6A, 0xBD, 0x55, 0xE8,
    ]
    for i, byte in enumerate(data):
        pos = (byte + i * 7 + state[i & 15]) & 15
        state[pos] ^= (byte + table[(i + pos) & 15]) & 255
        state[(pos + 5) & 15] = (state[(pos + 5) & 15] + byte + i) & 255
        state[(pos + 11) & 15] = ((state[(pos + 11) & 15] << 1) | (state[(pos + 11) & 15] >> 7)) & 255
    for r in range(12):
        nxt = state[:]
        for i, value in enumerate(state):
            nxt[i] = (value ^ table[(i + r) & 15] ^ ((state[(i - 1) & 15] + state[(i + 3) & 15]) & 255)) & 255
        state = nxt
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    out = []
    for value in state:
        out.append(alphabet[value >> 3])
        out.append(alphabet[((value & 7) << 2) ^ (len(data) & 3)])
    return "".join(out)


def func5(s: str) -> str:
    cps = [ord(ch) for ch in s]
    lanes = [0x13579BDF, 0x2468ACE0, 0xFDB97531, 0x0ECA8642]
    for i, cp in enumerate(cps):
        lane = i & 3
        shift = (cp + i) & 31
        x = (cp ^ (cp << 11) ^ (cp >> 7) ^ (i * 0x45D9F3B)) & 0xFFFFFFFF
        lanes[lane] = (lanes[lane] + x + ((lanes[(lane - 1) & 3] << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
        lanes[lane] ^= lanes[(lane + 1) & 3] >> 3
        if shift:
            lanes[lane] = ((lanes[lane] << shift) | (lanes[lane] >> (32 - shift))) & 0xFFFFFFFF
    for _ in range(9):
        a, b, c, d = lanes
        lanes = [
            (a + ((b ^ c) * 0x9E3779B1)) & 0xFFFFFFFF,
            (b ^ ((c + d) * 0x85EBCA77)) & 0xFFFFFFFF,
            (c + ((d ^ a) * 0xC2B2AE3D)) & 0xFFFFFFFF,
            (d ^ ((a + b) * 0x27D4EB2F)) & 0xFFFFFFFF,
        ]
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    acc = 0
    bits = 0
    out = []
    for word in lanes:
        for byte in word.to_bytes(4, "big"):
            acc = (acc << 8) | byte
            bits += 8
            while bits >= 5:
                bits -= 5
                out.append(alphabet[(acc >> bits) & 31])
    if bits:
        out.append(alphabet[(acc << (5 - bits)) & 31])
    return "".join(out)
PY
