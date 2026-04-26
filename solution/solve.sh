#!/bin/bash
set -euo pipefail

# This oracle demonstrates extracting the payload, inspecting it,
# and then re-implementing the behavior in pure Python.

cd /app

python3 - <<'PY'
import base64, zlib, marshal, types, dis
from pathlib import Path

b64 = Path("/app/func.serialized").read_text().strip()
xo = zlib.decompress(base64.b64decode(b64))
key = b"terminus-xor-key-v1"
raw = bytes(b ^ key[i % len(key)] for i, b in enumerate(xo))
code = marshal.loads(raw)

# Dump a disassembly for human review (simulates real workflow).
Path("/app/_oracle_dis.txt").write_text(dis.Bytecode(code).dis())

fn = types.FunctionType(code, {})

b64_2 = Path("/app/func2.serialized").read_text().strip()
xo_2 = zlib.decompress(base64.b64decode(b64_2))
raw_2 = bytes(b ^ key[i % len(key)] for i, b in enumerate(xo_2))
code_2 = marshal.loads(raw_2)
Path("/app/_oracle_dis2.txt").write_text(dis.Bytecode(code_2).dis())
fn2 = types.FunctionType(code_2, {})

b64_3 = Path("/app/func3.serialized").read_text().strip()
xo_3 = zlib.decompress(base64.b64decode(b64_3))
raw_3 = bytes(b ^ key[i % len(key)] for i, b in enumerate(xo_3))
code_3 = marshal.loads(raw_3)
Path("/app/_oracle_dis3.txt").write_text(dis.Bytecode(code_3).dis())
fn3 = types.FunctionType(code_3, {})

tests = {
    "abc": fn("abc"),
    "abc2": fn2("abc"),
    "abc3": fn3("abc"),
    "hello world": fn("hello world"),
    "": fn(""),
    "héllo": fn("héllo"),
}
Path("/app/_oracle_examples.json").write_text(str(tests))
PY

# Write final implementation.
cat > /app/decompiled.py <<'PY'
def func(s: str) -> str:
    b = s.encode("utf-8", errors="strict")

    def rol64(x: int, r: int) -> int:
        return ((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF

    T = [
        0x243F6A8885A308D3,
        0x13198A2E03707344,
        0xA4093822299F31D0,
        0x082EFA98EC4E6C89,
        0x452821E638D01377,
        0xBE5466CF34E90C6C,
        0xC0AC29B7C97C50DD,
        0x3F84D5B5B5470917,
        0x9216D5D98979FB1B,
        0xD1310BA698DFB5AC,
        0x2FFD72DBD01ADFB7,
        0xB8E1AFED6A267E96,
        0xBA7C9045F12C7F99,
        0x24A19947B3916CF7,
        0x0801F2E2858EFC16,
        0x636920D871574E69,
    ]

    h1 = (0x9E3779B97F4A7C15 ^ len(b)) & 0xFFFFFFFFFFFFFFFF
    h2 = (0xBF58476D1CE4E5B9 + (len(b) * 0x94D049BB133111EB)) & 0xFFFFFFFFFFFFFFFF

    for i, by in enumerate(b):
        k = T[(by ^ i) & 15]
        h1 ^= (k + by + (i << 1)) & 0xFFFFFFFFFFFFFFFF
        h1 = (h1 * 0xD6E8FEB86659FD93) & 0xFFFFFFFFFFFFFFFF
        h1 = rol64(h1, (by + i) & 63)

        h2 = (h2 + (h1 ^ k) + (by * 0x27D4EB2F165667C5)) & 0xFFFFFFFFFFFFFFFF
        h2 ^= rol64(h2, 29)
        h2 = (h2 * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF

    x = (h1 ^ rol64(h2, 17) ^ 0xA5A5A5A5A5A5A5A5) & 0xFFFFFFFFFFFFFFFF
    y = (h2 + rol64(h1, 41) + 0x3C79AC492BA7B653) & 0xFFFFFFFFFFFFFFFF
    z = (x * 0xBF58476D1CE4E5B9 + y) & 0xFFFFFFFFFFFFFFFF

    out = x.to_bytes(8, "big") + y.to_bytes(8, "big") + z.to_bytes(8, "big")

    alpha = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    bits = 0
    acc = 0
    enc = []
    for bb in out:
        acc = (acc << 8) | bb
        bits += 8
        while bits >= 5:
            bits -= 5
            enc.append(alpha[(acc >> bits) & 31])
    if bits:
        enc.append(alpha[(acc << (5 - bits)) & 31])
    return bytes(enc).decode("ascii")


def func2(s: str) -> str:
    b = s.encode("utf-8", errors="strict")

    def rol64(x: int, r: int) -> int:
        return ((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF

    T = [
        0x9E3779B97F4A7C15,
        0xBF58476D1CE4E5B9,
        0x94D049BB133111EB,
        0xD6E8FEB86659FD93,
        0x243F6A8885A308D3,
        0x13198A2E03707344,
        0xA4093822299F31D0,
        0x082EFA98EC4E6C89,
        0x452821E638D01377,
        0xBE5466CF34E90C6C,
        0xC0AC29B7C97C50DD,
        0x3F84D5B5B5470917,
        0x9216D5D98979FB1B,
        0xD1310BA698DFB5AC,
        0x2FFD72DBD01ADFB7,
        0xB8E1AFED6A267E96,
    ]

    s0 = (0x6A09E667F3BCC909 ^ len(b)) & 0xFFFFFFFFFFFFFFFF
    s1 = (0xBB67AE8584CAA73B + len(b) * 0x9E3779B185EBCA87) & 0xFFFFFFFFFFFFFFFF

    for i, by in enumerate(b):
        k = T[(i + by) & 15]
        s0 = (
            s0
            + (k ^ (by * 0x100000001B3))
            + rol64(s1, (by + 17) & 63)
        ) & 0xFFFFFFFFFFFFFFFF
        s0 ^= rol64(s0, 31)
        s1 = (s1 ^ (s0 + k)) & 0xFFFFFFFFFFFFFFFF
        s1 = (s1 * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF
        s1 = rol64(s1, (i * 7 + by) & 63)

    a = (s0 ^ rol64(s1, 23) ^ 0xD1B54A32D192ED03) & 0xFFFFFFFFFFFFFFFF
    b2 = (s1 + rol64(s0, 19) + 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    out = a.to_bytes(8, "big") + b2.to_bytes(8, "big")

    hexchars = "0123456789abcdef"
    res = []
    for idx, bb in enumerate(out):
        hi = (bb >> 4) & 0xF
        lo = bb & 0xF
        hi = (hi + (idx % 5)) & 0xF
        lo = (lo + ((idx * 3) % 7)) & 0xF
        res.append(hexchars[hi])
        res.append(hexchars[lo])
    return "".join(res)


def func3(s: str) -> str:
    b = s.encode("utf-8", errors="strict")

    def rol64(x: int, r: int) -> int:
        return ((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF

    a = 0x6C8E9CF570932BD5
    c = 0xD1B54A32D192ED03
    for i, by in enumerate(b):
        a = (a + (by + 1) * 0x9E3779B185EBCA87) & 0xFFFFFFFFFFFFFFFF
        a ^= rol64(a, (i + by) & 63)
        c = (c ^ (a + (by * 0x2545F4914F6CDD1D))) & 0xFFFFFFFFFFFFFFFF
        c = (c * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        c ^= rol64(c, 27)

    x = (a ^ rol64(c, 19) ^ 0xA4093822299F31D0) & 0xFFFFFFFFFFFFFFFF
    y = (c + rol64(a, 37) + 0x082EFA98EC4E6C89) & 0xFFFFFFFFFFFFFFFF

    alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(x.to_bytes(8, "big") + y.to_bytes(8, "big"), "big")
    if n == 0:
        return "1"
    out = []
    while n:
        n, rem = divmod(n, 58)
        out.append(alphabet[rem])
    out.reverse()
    return bytes(out).decode("ascii")
PY
