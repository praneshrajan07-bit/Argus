"""Serve web/dist the way the public site does: the same security rules, routes and file types. For trying it and testing it.

    python scripts/serve_public_page.py --port 8125 [--slow 200] [--flaky]

--slow: kilobytes per second. --flaky: every file of the checker breaks off halfway, or arrives damaged, the first time.
"""
from __future__ import annotations

import argparse
import fnmatch
import http.server
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from argus_verify.ui.showcase import public_site_config  # noqa: E402


def make_server(folder: Path, port: int, slow: int = 0, flaky: bool = False) -> http.server.ThreadingHTTPServer:
    config: dict[str, Any] = public_site_config()
    root = folder.resolve()
    asked: set[str] = set()

    class Site(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802 - the name the server class calls
            path = self.path.split("?", 1)[0]
            rule: dict[str, Any] = next((r for r in config["routes"] if fnmatch.fnmatchcase(path, r["route"])), {})
            wanted = str(rule.get("rewrite", path))
            file = (root / wanted.lstrip("/")).resolve()
            if file.is_dir():
                file /= "index.html"
            if not file.is_relative_to(root) or not file.is_file():
                fallback = config["navigationFallback"]
                excluded = any(fnmatch.fnmatchcase(path, pattern) for pattern in fallback["exclude"])
                file = root / "missing" if excluded else root / str(fallback["rewrite"]).lstrip("/")
            found = file.is_file()
            body = file.read_bytes() if found else b"Not found"
            headers = {**config["globalHeaders"], "Content-Type": config["mimeTypes"].get(file.suffix, "text/plain; charset=utf-8"), **rule.get("headers", {})}
            self.send_response(200 if found else 404)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if flaky and path.startswith("/engine/") and path.endswith((".gz", ".whl", ".zip", "/files.json")) and path not in asked:
                asked.add(path)
                if len(asked) % 2 or path.endswith("/files.json"):
                    self.wfile.write(body[: len(body) // 2])
                    self.close_connection = True
                    return
                body = body[:-1] + bytes([body[-1] ^ 1])
            step = 16_384
            try:
                for at in range(0, len(body), step):
                    self.wfile.write(body[at : at + step])
                    if slow:
                        time.sleep(step / 1024 / slow)
            except ConnectionError:  # the browser was closed, or went to another page
                self.close_connection = True

        def log_message(self, format: str, *args: Any) -> None:
            pass

    return http.server.ThreadingHTTPServer(("127.0.0.1", port), Site)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8125)
    parser.add_argument("--slow", type=int, default=0, help="Send this many kilobytes per second and file.")
    parser.add_argument("--folder", type=Path, default=ROOT / "web" / "dist")
    parser.add_argument("--flaky", action="store_true", help="Break off or damage every file of the checker the first time.")
    args = parser.parse_args()
    print(f"http://127.0.0.1:{args.port}/", flush=True)
    make_server(args.folder, args.port, args.slow, args.flaky).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
