# The real engine in a browser tab

This page ran the unmodified ARGUS engine in a real browser under a strict security policy: ready in about 5 seconds, 6 to 8 ms for a repeat check (`visits.txt`). It is a proof, not the page to ship.

To run it again, put these beside `index.html`, in a folder outside the repository:

1. `pyodide/`: the files listed in `pyodide_files.txt`, from Pyodide **0.29.3** (npm package `pyodide`, and its release packages for the wheels). Version 314.0.2 aborts on `cryptography`.
2. `argus_verify-1.1.0-py3-none-any.whl`: build it with `python -m build --wheel` or `pip wheel . --no-deps`.
3. `rfc8785-0.1.4-py3-none-any.whl`: `pip download rfc8785==0.1.4 --no-deps`.

Then `python serve_csp.py <folder> 8082` and open `http://127.0.0.1:8082/index.html`. The policy is written in `serve_csp.py`.

`light.mjs`, `min.mjs` and `step.mjs` do the same in Node, for finding out which part fails.
