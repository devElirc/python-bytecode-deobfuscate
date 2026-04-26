"""Tests that /app/decompiled.py faithfully reimplements five hidden functions."""

import ast
import base64
import importlib.util
import marshal
import random
import string
import subprocess
import types
import zlib
from pathlib import Path


NAMES = ("func", "func2", "func3", "func4", "func5")
PAYLOADS = {name: Path(f"/app/{name}.serialized") for name in NAMES}
DECOMPILED = Path("/app/decompiled.py")
KEY = b"terminus-xor-key-v2:braid-lattice"

# No hand-written solution should need large binary blobs or code-object field access.
_MAX_BYTES_LITERAL_LEN = 64

_CODE_OBJECT_FIELD_ATTRS = frozenset(
    {
        "co_argcount",
        "co_cellvars",
        "co_code",
        "co_consts",
        "co_exceptiontable",
        "co_filename",
        "co_firstlineno",
        "co_flags",
        "co_freevars",
        "co_kwonlyargcount",
        "co_lines",
        "co_linetable",
        "co_lnotab",
        "co_name",
        "co_names",
        "co_nlocals",
        "co_posonlyargcount",
        "co_qualname",
        "co_stacksize",
        "co_varnames",
    }
)
_FORBIDDEN_CODE_LIKE_ATTRS = frozenset({"__code__", "func_code", "f_code"})


def _load_decompiled_module():
    """Import /app/decompiled.py directly without depending on pytest's cwd."""
    spec = importlib.util.spec_from_file_location("decompiled", DECOMPILED)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_hidden_func(name: str):
    """Decode one verifier-only serialized payload into a callable function."""
    blob = PAYLOADS[name].read_text().strip()
    packed = zlib.decompress(base64.b64decode(blob))
    raw = bytes(byte ^ KEY[i % len(KEY)] for i, byte in enumerate(packed))
    code = marshal.loads(raw)
    return types.FunctionType(code, {})


def _random_unicode_string(rng: random.Random) -> str:
    """Generate valid strings with ASCII, whitespace, and multibyte characters."""
    pool = list(string.ascii_letters + string.digits + " _-\t\n")
    pool += [
        "\u00e9",
        "\u00df",
        "\u00f8",
        "\u03bb",
        "\u4e2d",
        "\u754c",
        "\u2713",
        "\u2211",
        "\U0001f40d",
    ]
    length = rng.randint(0, 320)
    return "".join(rng.choice(pool) for _ in range(length))


def test_decompiled_module_exists():
    """Verify the agent created the required /app/decompiled.py file."""
    assert DECOMPILED.is_file(), "Missing /app/decompiled.py"


def test_required_functions_are_exported():
    """Verify /app/decompiled.py exports exactly the requested call targets."""
    module = _load_decompiled_module()
    for name in NAMES:
        assert callable(getattr(module, name, None)), f"Missing callable {name}"


def test_no_payload_embedding_or_runtime_bytecode_loading():
    """Reject payloads, bytecode loaders, type()-based code reconstruction, and risky calls."""
    src = DECOMPILED.read_text(encoding="utf-8", errors="strict")
    assert max((len(line) for line in src.splitlines()), default=0) <= 320, (
        "decompiled.py contains an unusually long line; payload embedding is not allowed"
    )

    tree = ast.parse(src, filename="/app/decompiled.py")
    forbidden_imports = {
        "base64",
        "binascii",
        "builtins",
        "codecs",
        "ctypes",
        "dis",
        "importlib",
        "inspect",
        "io",
        "marshal",
        "os",
        "pathlib",
        "pickle",
        "socket",
        "subprocess",
        "sys",
        "types",
        "zlib",
    }
    forbidden_calls = {
        "type",
        "__import__",
        "compile",
        "eval",
        "exec",
        "getattr",
        "globals",
        "input",
        "locals",
        "open",
        "vars",
    }
    # Also block attribute-style calls like bytes.fromhex(...) that evade ast.Name checks.
    forbidden_call_attrs = forbidden_calls | {"fromhex", "from_bytes"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_imports
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_imports
        elif isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            assert len(node.value) <= _MAX_BYTES_LITERAL_LEN, (
                "decompiled.py embeds an oversized bytes literal; "
                "paste-the-bytecode style solutions are not allowed"
            )
        elif isinstance(node, ast.Attribute) and isinstance(node.attr, str):
            if node.attr in _CODE_OBJECT_FIELD_ATTRS or node.attr in _FORBIDDEN_CODE_LIKE_ATTRS:
                raise AssertionError(
                    "decompiled.py must not introspect or rebuild code objects "
                    f"(forbidden attribute access: {node.attr!r})"
                )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in forbidden_calls, (
                    f"Forbidden call in decompiled.py: {node.func.id}()"
                )
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in forbidden_call_attrs, (
                    f"Forbidden call in decompiled.py: ...{node.func.attr}(...)"
                )

    for name in NAMES:
        assert f"{name}.serialized" not in src
    assert "terminus-xor-key" not in src


def test_decompiled_does_not_read_payloads_at_runtime():
    """Ensure user code works after all serialized payloads are removed."""
    saved = {}
    for name, path in PAYLOADS.items():
        tmp = Path(f"/tmp/{name}.serialized.hidden")
        tmp.write_text(path.read_text())
        path.unlink()
        saved[path] = tmp
    try:
        proc = subprocess.run(
            [
                "python3",
                "-c",
                (
                    "import decompiled; "
                    "print(decompiled.func('abc')); "
                    "print(decompiled.func2('abc')); "
                    "print(decompiled.func3('abc')); "
                    "print(decompiled.func4('abc')); "
                    "print(decompiled.func5('abc'))"
                ),
            ],
            cwd="/app",
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr
    finally:
        for path, tmp in saved.items():
            path.write_text(tmp.read_text())
            tmp.unlink()


def test_behavior_matches_hidden_functions_on_fixtures():
    """Compare all functions against hidden implementations on fixed edge cases."""
    module = _load_decompiled_module()
    hidden = {name: _load_hidden_func(name) for name in NAMES}
    fixtures = [
        "",
        "abc",
        "hello world",
        "hello world \u2713",
        "\u03bbambda-\u4e2d\u754c",
        "line1\nline2\tend",
        "0" * 257,
        "\U0001f40d" * 13,
    ]

    for value in fixtures:
        for name in NAMES:
            assert getattr(module, name)(value) == hidden[name](value)


def test_behavior_matches_hidden_functions_on_random_inputs():
    """Compare every exported function against randomized hidden-function outputs."""
    module = _load_decompiled_module()
    hidden = {name: _load_hidden_func(name) for name in NAMES}
    rng = random.Random(7331)

    for _ in range(1500):
        value = _random_unicode_string(rng)
        for name in NAMES:
            assert getattr(module, name)(value) == hidden[name](value)


def test_functions_are_deterministic():
    """Verify repeated calls with the same input produce stable outputs."""
    module = _load_decompiled_module()
    value = "repeatable-\u2713-\U0001f40d"
    for name in NAMES:
        fn = getattr(module, name)
        assert fn(value) == fn(value)


def test_unicode_encode_errors_match_hidden_functions():
    """Verify unpaired surrogate exception behavior matches the hidden functions."""
    module = _load_decompiled_module()
    hidden = {name: _load_hidden_func(name) for name in NAMES}
    value = "bad-surrogate-\ud800"

    for name in NAMES:
        try:
            hidden[name](value)
            hidden_exc = None
        except Exception as exc:  # noqa: BLE001
            hidden_exc = type(exc)

        try:
            getattr(module, name)(value)
            user_exc = None
        except Exception as exc:  # noqa: BLE001
            user_exc = type(exc)

        assert user_exc == hidden_exc
