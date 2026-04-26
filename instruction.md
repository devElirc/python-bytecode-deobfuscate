There’s an obfuscated Python function stored as a single-line blob in `/app/func.serialized`. Please reverse-engineer its behavior and write a standalone Python module at `/app/decompiled.py` that defines **two** functions:

- `func(s: str) -> str`
- `func2(s: str) -> str`
- `func3(s: str) -> str`

All functions in `/app/decompiled.py` should behave exactly like their corresponding hidden functions for any valid input string, use only the Python standard library, and be deterministic and pure: no file, network, or process access while importing the module or calling `func` / `func2` / `func3`. Do not read `/app/func.serialized` at runtime, embed the serialized payload or an equivalent encoded blob, or decode/load Python bytecode from your final module. In particular, `/app/decompiled.py` must not import `base64`, `zlib`, `marshal`, `types`, `dis`, or `inspect`, and must not call `exec`, `eval`, or `compile`.
