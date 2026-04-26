"""Tests that /app/decompiled.py reimplements hidden function behavior."""

import ast
import base64
import importlib
import marshal
import random
import string
import subprocess
import types
import zlib
from pathlib import Path


PAYLOAD = Path("/app/func.serialized")
PAYLOAD2 = Path("/app/func2.serialized")
PAYLOAD3 = Path("/app/func3.serialized")
DECOMPILED = Path("/app/decompiled.py")


def _load_hidden_func():
    """Decode the serialized payload into a callable function (verifier-only)."""
    b64 = PAYLOAD.read_text().strip()
    xo = zlib.decompress(base64.b64decode(b64))
    key = b"terminus-xor-key-v1"
    raw = bytes(b ^ key[i % len(key)] for i, b in enumerate(xo))
    code = marshal.loads(raw)
    return types.FunctionType(code, {})


def _load_hidden_func2():
    """Decode the second serialized payload into a callable function (verifier-only)."""
    b64 = PAYLOAD2.read_text().strip()
    xo = zlib.decompress(base64.b64decode(b64))
    key = b"terminus-xor-key-v1"
    raw = bytes(b ^ key[i % len(key)] for i, b in enumerate(xo))
    code = marshal.loads(raw)
    return types.FunctionType(code, {})


def _load_hidden_func3():
    """Decode the third serialized payload into a callable function (verifier-only)."""
    b64 = PAYLOAD3.read_text().strip()
    xo = zlib.decompress(base64.b64decode(b64))
    key = b"terminus-xor-key-v1"
    raw = bytes(b ^ key[i % len(key)] for i, b in enumerate(xo))
    code = marshal.loads(raw)
    return types.FunctionType(code, {})


def _random_unicode_string(rng: random.Random) -> str:
    """Generate a varied but valid UTF-8 string."""
    # Mix ASCII, whitespace, and a few multi-byte chars.
    pool = (
        list(string.ascii_letters + string.digits + " _-")
        + ["é", "ß", "ø", "λ", "中", "界", "✓", "∑", "🐍"]
    )
    n = rng.randint(0, 256)
    return "".join(rng.choice(pool) for _ in range(n))


def test_decompiled_module_exists():
    """Verify the agent created /app/decompiled.py."""
    assert DECOMPILED.is_file(), "Missing /app/decompiled.py"


def test_no_payload_embedding_or_bytecode_decoding():
    """Reject solutions that embed the payload or decode bytecode at runtime."""
    src = DECOMPILED.read_text(encoding="utf-8", errors="strict")

    # Heuristic: block large single-line blobs.
    assert max((len(line) for line in src.splitlines()), default=0) <= 300, (
        "decompiled.py contains an unusually long line; "
        "payload embedding is not allowed"
    )

    tree = ast.parse(src, filename="/app/decompiled.py")
    forbidden_imports = {
        "base64",
        "dis",
        "inspect",
        "marshal",
        "os",
        "pathlib",
        "socket",
        "subprocess",
        "types",
        "zlib",
    }
    forbidden_calls = {"__import__", "compile", "eval", "exec", "input", "open"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_imports
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                assert node.module.split(".")[0] not in forbidden_imports
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in forbidden_calls:
                msg = f"Forbidden call in decompiled.py: {node.func.id}()"
                raise AssertionError(msg)

    assert "func.serialized" not in src, (
        "Should not reference /app/func.serialized in source"
    )
    assert "func2.serialized" not in src, (
        "Should not reference /app/func2.serialized in source"
    )
    assert "func3.serialized" not in src, (
        "Should not reference /app/func3.serialized in source"
    )


def test_decompiled_does_not_read_payload_runtime():
    """Ensure user code doesn't depend on reading func.serialized at runtime."""
    # Move payload away. Runtime dependencies on it should fail here.
    tmp = Path("/tmp/func.serialized.hidden")
    tmp.write_text(PAYLOAD.read_text())
    PAYLOAD.unlink()
    tmp2 = Path("/tmp/func2.serialized.hidden")
    tmp2.write_text(PAYLOAD2.read_text())
    PAYLOAD2.unlink()
    tmp3 = Path("/tmp/func3.serialized.hidden")
    tmp3.write_text(PAYLOAD3.read_text())
    PAYLOAD3.unlink()
    try:
        proc = subprocess.run(
            [
                "python3",
                "-c",
                "import decompiled; print(decompiled.func('abc')); print(decompiled.func2('abc')); print(decompiled.func3('abc'))",
            ],
            cwd="/app",
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr
    finally:
        PAYLOAD.write_text(tmp.read_text())
        tmp.unlink()
        PAYLOAD2.write_text(tmp2.read_text())
        tmp2.unlink()
        PAYLOAD3.write_text(tmp3.read_text())
        tmp3.unlink()


def test_behavior_matches_hidden_function_on_random_inputs():
    """Compare against the hidden function on many randomized inputs."""
    hidden = _load_hidden_func()
    hidden2 = _load_hidden_func2()
    hidden3 = _load_hidden_func3()

    # Import user implementation
    proc = subprocess.run(
        ["python3", "-c", "import decompiled; import json; print('ok')"],
        cwd="/app",
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr

    decompiled = importlib.import_module("decompiled")
    assert hasattr(decompiled, "func")
    assert hasattr(decompiled, "func2")
    assert hasattr(decompiled, "func3")

    rng = random.Random(1337)
    for _ in range(2000):
        s = _random_unicode_string(rng)
        assert decompiled.func(s) == hidden(s)
        assert decompiled.func2(s) == hidden2(s)
        assert decompiled.func3(s) == hidden3(s)


def test_function_is_deterministic():
    """Calling func twice with same input yields same output."""
    decompiled = importlib.import_module("decompiled")
    s = "hello world ✓"
    assert decompiled.func(s) == decompiled.func(s)
    assert decompiled.func2(s) == decompiled.func2(s)
    assert decompiled.func3(s) == decompiled.func3(s)


def test_unicode_encode_errors_match_hidden():
    """Unpaired surrogates should raise the same exception behavior as the hidden funcs."""
    hidden = _load_hidden_func()
    hidden2 = _load_hidden_func2()
    hidden3 = _load_hidden_func3()
    decompiled = importlib.import_module("decompiled")

    s = "bad-surrogate-\ud800"

    for user_fn, hid_fn in (
        (decompiled.func, hidden),
        (decompiled.func2, hidden2),
        (decompiled.func3, hidden3),
    ):
        try:
            hid_fn(s)
            hid_exc = None
        except Exception as e:  # noqa: BLE001
            hid_exc = type(e)

        try:
            user_fn(s)
            user_exc = None
        except Exception as e:  # noqa: BLE001
            user_exc = type(e)

        assert user_exc == hid_exc
