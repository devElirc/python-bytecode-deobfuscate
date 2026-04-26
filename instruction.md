We have five old serialized CPython 3.12 functions in `/app/func.serialized`, `/app/func2.serialized`, `/app/func3.serialized`, `/app/func4.serialized`, and `/app/func5.serialized`. 
Please recover what they do and replace them with a clean source implementation in `/app/decompiled.py`.

That file should expose `func`, `func2`, `func3`, `func4`, and `func5`. 
Each one takes a single `str` and returns the same `str` as the matching serialized function. 
The final module needs to be normal standalone Python: no reading those serialized files, no embedded payload blob, no dynamic imports, no bytecode loading, and no `exec`/`eval` style code execution when the module is imported or the functions are called.
