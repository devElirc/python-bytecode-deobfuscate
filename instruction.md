I dropped five serialized Python functions into `/app`: `func.serialized`, `func2.serialized`, `func3.serialized`, `func4.serialized`, and `func5.serialized`.

Please reverse them and write the real code in `/app/decompiled.py`. 
That file should export five plain functions: `func`, `func2`, `func3`, `func4`, and `func5`.

Use whatever you need while investigating, like `marshal`, `dis`, or a quick helper script. 
Just do not leave that investigation code in `decompiled.py`.

Each function should take one string and return one string. 
The output needs to match the original functions, including strict UTF-8 behavior for bad strings like unpaired surrogates.

There is also `/app/payloads.meta`. It applies to all five payloads. 
It gives the shared encoding and a rough key clue, but it is not the full answer.

The final `/app/decompiled.py` should be clean hand-written Python. 
It should not read the serialized files, load the blobs, paste the blobs, or depend on those files being present. The checker may delete them.

Keep `/app/decompiled.py` clean too. No line should be longer than 320 characters. 
Do not leave comments or string values that mention the serialized file names. 
Do not include the key text `terminus-xor-key`.

Also, do not import these modules in that file: `base64`, `builtins`, `dis`, `importlib`, `inspect`, `marshal`, `os`, `pathlib`, `pickle`, `socket`, `subprocess`, `sys`, `types`, or `zlib`.

And do not call these names directly anywhere in the module: `__import__`, `compile`, `eval`, `exec`, `getattr`, `globals`, `input`, `locals`, `open`, or `vars`.

When I import `/app/decompiled.py`, all five functions should be there and should behave like the originals without pointing back to the serialized files.