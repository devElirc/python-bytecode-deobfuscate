"""Tests that /app/decompiled.py faithfully reimplements five hidden functions."""

import ast
import base64
import json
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
# Reject `bytes([...])` / `bytearray([...])` with long literal lists (bytecode smuggling).
_MAX_BYTES_FACTORY_LITERAL_ELEMS = 96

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
_FORBIDDEN_CODE_FACTORY_ATTRS = frozenset({"FunctionType", "CodeType"})
_FORBIDDEN_DUNDER_NAMES = frozenset({"__builtins__", "__builtin__"})
# Bare references to dynamic-execution helpers (blocks `[eval][0](...)`, curried `(lambda: eval)()('x')`, …).
_FORBIDDEN_BARE_NAME_IDS = frozenset({"eval", "exec", "compile", "__import__"})
# Attribute hooks commonly used to reach `object` subclasses / globals without `getattr`.
_FORBIDDEN_OBJ_INTROSPECT_ATTRS = frozenset(
    {
        "__subclasses__",
        "__mro__",
        "__globals__",
        "__reduce__",
        "__reduce_ex__",
        "gi_code",
        "gi_frame",
    }
)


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
        "operator",
        "code",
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
        "hasattr",
        "input",
        "locals",
        "open",
        "setattr",
        "delattr",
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
        elif isinstance(node, ast.Name) and node.id in _FORBIDDEN_BARE_NAME_IDS:
            raise AssertionError(
                "decompiled.py must not reference eval/exec/compile/__import__ by name "
                f"(found {node.id!r})"
            )
        elif isinstance(node, ast.Name) and node.id in _FORBIDDEN_DUNDER_NAMES:
            raise AssertionError(
                "decompiled.py must not reference __builtins__ / __builtin__ "
                f"(found bare name {node.id!r})"
            )
        elif isinstance(node, ast.Subscript):
            if isinstance(node.value, ast.Name) and node.value.id in _FORBIDDEN_DUNDER_NAMES:
                raise AssertionError(
                    "decompiled.py must not subscript __builtins__ / __builtin__ "
                    "(dynamic lookup of callables is not allowed)"
                )
        elif isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            assert len(node.value) <= _MAX_BYTES_LITERAL_LEN, (
                "decompiled.py embeds an oversized bytes literal; "
                "paste-the-bytecode style solutions are not allowed"
            )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in _FORBIDDEN_BARE_NAME_IDS:
                raise AssertionError(
                    "decompiled.py must not define a function named "
                    f"{node.name!r} (dynamic execution escape hatch)"
                )
        elif isinstance(node, ast.ClassDef):
            if node.name in _FORBIDDEN_BARE_NAME_IDS:
                raise AssertionError(
                    "decompiled.py must not define a class named "
                    f"{node.name!r} (dynamic execution escape hatch)"
                )
        elif isinstance(node, ast.arg):
            if node.arg in _FORBIDDEN_BARE_NAME_IDS | _FORBIDDEN_DUNDER_NAMES:
                raise AssertionError(
                    "decompiled.py must not use a forbidden parameter name "
                    f"{node.arg!r}"
                )
        elif isinstance(node, ast.Attribute) and isinstance(node.attr, str):
            if isinstance(node.value, ast.Name) and node.value.id in _FORBIDDEN_DUNDER_NAMES:
                raise AssertionError(
                    "decompiled.py must not use attribute access on "
                    "__builtins__ / __builtin__ (covers __getitem__ and similar)"
                )
            if node.attr in _FORBIDDEN_OBJ_INTROSPECT_ATTRS:
                raise AssertionError(
                    "decompiled.py must not use object-introspection attributes "
                    f"such as {node.attr!r} (common gadget chain for code execution)"
                )
            if (
                node.attr in _CODE_OBJECT_FIELD_ATTRS
                or node.attr in _FORBIDDEN_CODE_LIKE_ATTRS
                or node.attr in _FORBIDDEN_CODE_FACTORY_ATTRS
            ):
                raise AssertionError(
                    "decompiled.py must not introspect or rebuild code objects "
                    f"(forbidden attribute access: {node.attr!r})"
                )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Subscript):
                raise AssertionError(
                    "decompiled.py must not use subscript-based dynamic calls "
                    "(e.g. mapping[key](...)); call only statically named functions"
                )
            if isinstance(node.func, ast.Name) and node.func.id in (
                "bytes",
                "bytearray",
            ):
                if node.args:
                    a0 = node.args[0]
                    if isinstance(a0, (ast.ListComp, ast.GeneratorExp)):
                        raise AssertionError(
                            f"decompiled.py must not call {node.func.id}(<comprehension>); "
                            "that pattern can smuggle bytecode without a long literal list"
                        )
                    if isinstance(a0, (ast.List, ast.Tuple)):
                        if len(a0.elts) > _MAX_BYTES_FACTORY_LITERAL_ELEMS:
                            raise AssertionError(
                                "decompiled.py must not build long byte vectors via "
                                f"{node.func.id}([...]) / {node.func.id}((...),); "
                                "embed bytecode constants another way"
                            )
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


# Multiple probes so a solution cannot hard-code only ``'abc'`` while still reloading payloads.
_PAYLOAD_REMOVAL_PROBES = ("abc", "", "probe-\u2713-\U0001f40d")


def test_decompiled_does_not_read_payloads_at_runtime():
    """After payloads are gone, outputs must still match the hidden implementations."""
    hidden = {name: _load_hidden_func(name) for name in NAMES}
    expected = {
        probe: [hidden[name](probe) for name in NAMES] for probe in _PAYLOAD_REMOVAL_PROBES
    }

    saved: dict[Path, Path] = {}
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
                    "import json\n"
                    "import decompiled\n"
                    "probes = ['abc', '', 'probe-\\u2713-\\U0001f40d']\n"
                    "out = {p: [decompiled.func(p), decompiled.func2(p), decompiled.func3(p), "
                    "decompiled.func4(p), decompiled.func5(p)] for p in probes}\n"
                    "print(json.dumps(out, ensure_ascii=False, sort_keys=True))\n"
                ),
            ],
            cwd="/app",
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, (
            f"subprocess failed rc={proc.returncode}\nstderr={proc.stderr}\n"
            f"stdout={proc.stdout!r}"
        )
        raw_out = proc.stdout.strip()
        assert raw_out, "subprocess produced empty stdout"
        assert "\n" not in raw_out, (
            "subprocess must print a single JSON line (no debug prints to stdout)"
        )
        got = json.loads(raw_out)
        assert got == expected, (
            "decompiled.py disagreed with hidden functions after payloads were removed: "
            f"got {got!r} expected {expected!r}"
        )
        for probe, row in got.items():
            assert all(isinstance(x, str) for x in row), (
                f"each function must return str for probe {probe!r} after payloads removed"
            )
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
