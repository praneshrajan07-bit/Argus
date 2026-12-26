"""Pack the engine for the public page, so that it runs inside the browser tab and nothing is uploaded.

    python scripts/build_browser_engine.py            writes web/public/engine, which the web build copies along

What goes in: this repository's own Python files, unchanged; Pyodide (Python for the browser); and the three libraries the
engine needs. Every file from elsewhere is pinned by its SHA-256 and refused when it differs. The page itself loads nothing
from another site: these files are served beside it. The folder's name is a fingerprint of all of it, so a page never mixes
two versions.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "web" / "public" / "engine"
CACHE = Path.home() / ".cache" / "argus-browser-engine"
PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.29.3/full/"

# name -> (SHA-256, where it comes from when not from Pyodide's own release)
PINNED: dict[str, tuple[str, str]] = {
    "pyodide.mjs": ("23213d27e9dacbda6f25f955fb38dabfc40ada082c04ee253047ea5dddcaa3b5", ""),
    "pyodide.asm.js": ("1263f02b5b26099b96112378156f242dd98b39a8201ba7765e5fe3d455c5ce91", ""),
    "pyodide.asm.wasm": ("e2f4ee75b325e35eb31bfb8c613d4dd5098f5502c156a97847686875b5025480", ""),
    "pyodide-lock.json": ("3256ffc76388de0e37f4b34d42ab484268d1afc675179ff97b2a5bb14f84ccac", ""),
    "python_stdlib.zip": ("4298b6ee445cb724c3973437da47789752b9e6ff4e26619026b283ec801fc46b", ""),
    "pydantic-2.12.5-py3-none-any.whl": ("a56b56d0a0942fbd5cf24a9c9195eb5bdfeceea17ddb3e1cd174db43be4e88dc", ""),
    "pydantic_core-2.41.5-cp313-cp313-pyodide_2025_0_wasm32.whl": ("dd259177c9159a866334e2ac040aca973b8205cc884b3297cb5b2dc6bef8d629", ""),
    "annotated_types-0.7.0-py3-none-any.whl": ("107c6d0a31af3ce347cad1990976cca76373de2ef51dfbffff84fe10cb7b2c19", ""),
    "typing_extensions-4.15.0-py3-none-any.whl": ("b57583f623dd3df72e6ace8a4061c3e4f0683755165ef73b4cd44ac3df92ddb9", ""),
    "typing_inspection-0.4.2-py3-none-any.whl": ("5c4d0bade04cec6ac0d03c227c8bdb7c59218e4c6d759b5ac0cea5c34f6a72aa", ""),
    "cryptography-46.0.3-cp313-abi3-pyodide_2025_0_wasm32.whl": ("8dcec3549f85ea9df0941f75339fa5539d3b4a87ea0a47ab1957fd30c3878419", ""),
    "cffi-1.17.1-cp313-cp313-pyodide_2025_0_wasm32.whl": ("a91747e5e4d982e7e7b2f158f2d06302c4205198ccec688e34b9c310e4417da7", ""),
    "pycparser-2.22-py3-none-any.whl": ("778a41679914eee8499ce3d37a8d15d808d8972e70aa02eef13ac59649559aaa", ""),
    "six-1.17.0-py2.py3-none-any.whl": ("1f715fc699e802b31e53290ead6c16a4d6a8da462a225d2e06097fce45ab70b9", ""),
    "libopenssl-1.1.1w.zip": ("eaec7126f466a33ea4121fd230211bb01e9ad1c5748f3cd0b4b1c8677b4ac90a", ""),
    "ssl-1.0.0-cp313-cp313-pyodide_2025_0_wasm32.whl": ("23a3fe862983d6798a51a0a63ac55356891751084927a7bde979dc4d6d52e0b5", ""),
    "tzdata-2025.3-py2.py3-none-any.whl": ("39db9ad12044be29b71e3ab24b905956fca75ae6fb25f9bc2062043c293d0f50", ""),
    "rfc8785-0.1.4-py3-none-any.whl": (
        "520d690b448ecf0703691c76e1a34a24ddcd4fc5bc41d589cb7c58ec651bcd48",
        "https://files.pythonhosted.org/packages/4d/78/119878110660b2ad709888c8a1614fce7e2fab39080ab960656dc8605bf6/rfc8785-0.1.4-py3-none-any.whl",
    ),
}
# Files that are not packed already. They travel compressed whatever the web server does, and the worker unpacks them.
SQUEEZED = frozenset({"pyodide.asm.wasm", "pyodide-lock.json"})
SCRIPTS = frozenset({"pyodide.mjs", "pyodide.asm.js"})  # loaded by the browser itself, which only takes them plain


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def pinned_file(name: str, beside: Path | None) -> bytes:
    """One file from elsewhere: from a folder that has it, from the cache, or from its release. Always checked."""
    wanted, url = PINNED[name]
    for place in (beside, CACHE):
        if place is not None and (place / name).is_file() and _sha256(raw := (place / name).read_bytes()) == wanted:
            return raw
    with urllib.request.urlopen(url or PYODIDE + name, timeout=60) as response:  # noqa: S310 - https only, and pinned below
        raw = bytes(response.read())
    if _sha256(raw) != wanted:
        raise SystemExit(f"{name} is not the file that was pinned. Nothing was written.")
    CACHE.mkdir(parents=True, exist_ok=True)
    (CACHE / name).write_bytes(raw)
    return raw


def own_engine() -> bytes:
    """This repository's Python files as one archive, the same bytes every time."""
    package = ROOT / "argus_verify"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(p for p in package.rglob("*") if p.is_file() and (p.suffix in (".py", ".json") or p.name == "py.typed")):
            entry = zipfile.ZipInfo(path.relative_to(ROOT).as_posix(), (1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, path.read_bytes().replace(b"\r\n", b"\n"))
    return out.getvalue()


def build(beside: Path | None = None) -> dict[str, object]:
    files = {name: pinned_file(name, beside) for name in PINNED}
    files["argus.zip"] = own_engine()
    worker = (ROOT / "web" / "engine" / "worker.js").read_bytes().replace(b"\r\n", b"\n")
    listed = []
    served: dict[str, bytes] = {}
    for name, raw in sorted(files.items()):
        squeezed = name in SQUEEZED
        served[name + ".gz" if squeezed else name] = body = gzip.compress(raw, 9, mtime=0) if squeezed else raw
        listed.append({"name": name, "bytes": len(body), "sha256": _sha256(raw), "gzip": squeezed, "script": name in SCRIPTS})
    version = _sha256(json.dumps(listed, sort_keys=True).encode() + worker)[:16]
    manifest = {"version": version, "bytes": sum(len(body) for body in served.values()), "files": listed}
    for old in [p for p in OUT.rglob("*") if p.is_file()] if OUT.exists() else []:
        old.unlink()
    shutil.rmtree(OUT, ignore_errors=True)  # a folder that some other program holds open may stay, but it is empty
    folder = OUT / version
    folder.mkdir(parents=True, exist_ok=True)
    for name, body in served.items():
        (folder / name).write_bytes(body)
    text = json.dumps(manifest, indent=1).encode() + b"\n"
    (folder / "files.json").write_bytes(text)
    (folder / "worker.js").write_bytes(worker)
    (OUT / "current.json").write_bytes(json.dumps({"version": version, "bytes": manifest["bytes"]}).encode() + b"\n")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--beside", type=Path, help="A folder that already has some of the pinned files.")
    manifest = build(parser.parse_args().beside)
    print(f"web/public/engine/{manifest['version']}: {len(PINNED) + 1} files, {int(str(manifest['bytes'])) / 1e6:.1f} MB to download once.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
