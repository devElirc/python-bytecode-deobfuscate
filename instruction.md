Someone left five CPython 3.12 functions on disk as one-line blobs: `/app/func.serialized` through `/app/func5.serialized`. 
Your job is to figure out what each one actually does—`marshal`, `dis`, scratch scripts, whatever helps you think—then ship the real behavior as normal Python in `/app/decompiled.py` with five top-level callables named `func`, `func2`, `func3`, `func4`, and `func5`. Each takes a single `str` and returns a `str`. Anything you used only for reverse engineering should stay out of that final file.

There is a small `/app/payloads.meta` that describes the shared packing for all five payloads (format hint, vague key label, count). Treat it as orientation, not the whole puzzle.

When the harness compares you to the originals, it cares about more than “same answer on happy paths.” Match the hidden implementations on weird Unicode too, but read this carefully: not every function goes through UTF-8 `encode(..., errors="strict")`. 
Some do and will raise `UnicodeEncodeError` on unpaired surrogates; others walk code points with `ord()` and quietly accept the same string. 
Copy the per-function behavior you see in the bytecode—do not assume all five agree.

The deliverable should read like code a human would maintain: no opening the `.serialized` files from `decompiled.py`, no pasting the blobs into source, no depending on those files still being on disk (the tests delete them to prove independence). 
Keep every line at or under 320 characters so one-liner pastes cannot slip through. 
Do not spell out literal substrings like `func.serialized` / `func2.serialized` / … anywhere in the file (comments or strings). Do not embed the XOR key substring `terminus-xor-key` anywhere in source.

The grader parses `decompiled.py` with the AST. 
You must not import these top-level modules (including `from foo import …` where `foo` is on the list): `base64`, `binascii`, `builtins`, `codecs`, `ctypes`, `dis`, `importlib`, `inspect`, `io`, `marshal`, `os`, `pathlib`, `pickle`, `socket`, `subprocess`, `sys`, `types`, or `zlib`. 
You also must not call these by bare name, nor as the final piece of a dotted call such as `bytes.fromhex` / `int.from_bytes`: `type`, `__import__`, `compile`, `eval`, `exec`, `getattr`, `globals`, `input`, `locals`, `open`, `vars`, `fromhex`, or `from_bytes`. Skip embedding chunky `bytes` literals too—the checker rejects any `bytes` constant longer than 64 bytes. Finally, do not poke at live code objects: no `__code__`, `f_code`, `func_code`, or the usual `co_*` bytecode introspection fields the checker knows about (`co_code`, `co_consts`, `co_names`, and friends).

If `import decompiled` works, all five functions are present, and they still behave correctly after the serialized files vanish, you are pointed in the right direction.
