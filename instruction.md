Someone left five CPython 3.12 functions on disk as one-line blobs: `/app/func.serialized` through `/app/func5.serialized`. 
Your job is to figure out what each one actually does. Use whatever helps you think—`marshal`, `dis`, throwaway scripts in another file if you like—then put the real behavior into normal Python at `/app/decompiled.py` as five top-level callables named `func`, `func2`, `func3`, `func4`, and `func5`. 
Each one takes a single `str` and returns a `str`. Leave the reverse-engineering scaffolding out of that final file.

There is a small `/app/payloads.meta` that hints at the shared packing (format, a vague label for the key, how many payloads). 
Treat it as orientation, not the whole story.

When the harness compares you to the originals, it cares about more than matching on tidy ASCII. 
You need to match the hidden implementations on odd Unicode too. Read this part twice: not every function uses UTF-8 `encode(..., errors="strict")` the same way. Some do, and they will raise `UnicodeEncodeError` on unpaired surrogates. 
Others walk code points with `ord()` and quietly accept the same string. 
Copy what you see in the bytecode for each function. Do not assume all five agree.

The file you ship should look like something a teammate could maintain. That means `decompiled.py` must not open the `.serialized` files, must not paste the blobs into source, and must not assume those files will still exist. The tests delete them on purpose to prove your code stands on its own. Keep every line at or under 320 characters so giant one-liner pastes cannot slip through. Do not spell out literal substrings like `func.serialized` / `func2.serialized` / … anywhere in the file, including comments or strings. Do not embed the XOR key substring `terminus-xor-key` anywhere in source.

The grader reads `decompiled.py` with the AST, and the rules are strict about how you are allowed to express yourself there.

You may not import these as top-level modules (this includes `from foo import …` when `foo` is on the list): `base64`, `binascii`, `builtins`, `code`, `codecs`, `ctypes`, `dis`, `importlib`, `inspect`, `io`, `marshal`, `operator`, `os`, `pathlib`, `pickle`, `socket`, `subprocess`, `sys`, `types`, or `zlib`.

You may not call the following by bare name, nor as the dotted tail of a call such as `bytes.fromhex` or `int.from_bytes`: `type`, `__import__`, `compile`, `eval`, `exec`, `getattr`, `globals`, `hasattr`, `input`, `locals`, `open`, `setattr`, `delattr`, `vars`, `fromhex`, or `from_bytes`.

The checker also rejects bare uses of the names `eval`, `exec`, `compile`, and `__import__` anywhere they appear as ordinary identifiers, because that blocks indirection tricks like `[eval][0](...)` or `(lambda: eval)()('...')`. You cannot define a function or a class with one of those four names either, and you cannot use them as parameter names (or `__builtins__` / `__builtin__` as parameter names).

Stay light on raw bytes in source. Any `bytes` literal longer than 64 bytes is rejected. So is a long `bytes([...])` or `bytearray((...))` built from a huge literal list or tuple. 
The checker also rejects `bytes(...)` or `bytearray(...)` when the argument is a list comprehension or a generator expression, since that is another common way people try to smuggle bytecode without a giant literal.

Treat the runtime `__builtins__` / `__builtin__` object as off limits. Do not spell those names as bare identifiers. 
Do not subscript them. Do not take attributes from them (that covers patterns like `__builtins__.__getitem__(...)`). 
Do not call a value you obtained by subscripting, either—something shaped like `mapping[key](...)` is rejected because it is the usual pattern for sneaking dynamic calls back in.

Do not introspect or rebuild live code objects, and do not walk classic gadget-style attribute chains. 
That means no `__code__`, `f_code`, or `func_code`, no attribute names `FunctionType` or `CodeType`, no `__subclasses__`, `__mro__`, `__globals__`, `__reduce__`, `__reduce_ex__`, `gi_code`, or `gi_frame`, and none of the usual `co_*` fields people use to poke at bytecode (`co_code`, `co_consts`, `co_names`, and the rest the checker already knows about).

If `import decompiled` works, all five callables are there, and they still return exactly what the hidden originals return on several fixed probe strings (not just one lucky input) even after the serialized files disappear, you are pointed in the right direction.
