"""The public page: only it may run compiled code, nothing may run text as code, and its engine is this repository's own."""
from __future__ import annotations

import http.client
import io
import json
import re
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

import pytest

from argus_verify.ui.security import SIDECAR_STRICT_CSP
from argus_verify.ui.showcase import public_site_config
from scripts import build_browser_engine
from scripts.serve_public_page import make_server

ROOT = Path(__file__).parents[1]


def _rules() -> dict[str, str]:
    config = public_site_config()
    return {"everywhere": config["globalHeaders"]["Content-Security-Policy"], **{r["route"]: r["headers"]["Content-Security-Policy"] for r in config["routes"] if "Content-Security-Policy" in r.get("headers", {})}}


def test_only_the_page_and_its_engine_may_run_compiled_code() -> None:
    rules = _rules()
    assert {route for route, rule in rules.items() if "wasm-unsafe-eval" in rule} == {"/", "/index.html", "/engine/*", "/engine/current.json"}
    assert rules["everywhere"] == SIDECAR_STRICT_CSP
    for rule in rules.values():
        assert "'unsafe-eval'" not in rule and "unsafe-inline" not in rule and "default-src 'none'" in rule
        assert re.search(r"connect-src 'self'(?:;|$)", rule)  # it can ask this site and nobody else
        assert "http:" not in rule and "https:" not in rule and " data:" not in rule.replace("img-src 'self' data:", "")
    assert "trusted-types argus-engine" in rules["/"] and "require-trusted-types-for 'script'" in rules["/"]


def test_the_pages_script_policy_names_two_addresses() -> None:
    engine = (ROOT / "web" / "src" / "check" / "engine.ts").read_text(encoding="utf-8")
    assert r"const ours = /^\/(?:sw\.js|engine\/[0-9a-f]{16}\/worker\.js)$/;" in engine
    everything = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "web" / "src" / "check").glob("*.ts*")) + (ROOT / "web" / "engine" / "worker.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|\beval\(|new Function|XMLHttpRequest|sendBeacon|WebSocket", everything)
    assert re.findall(r"https?://[^\s\"'`)]+", everything) == ["https://www.fincen.gov/resources/sar/sar-narratives-best-practices/"]  # a link, and nothing it asks


def test_the_engine_is_this_repositorys_own_and_always_the_same() -> None:
    packed = build_browser_engine.own_engine()
    assert packed == build_browser_engine.own_engine()
    with zipfile.ZipFile(io.BytesIO(packed)) as archive:
        names = archive.namelist()
        assert "argus_verify/report_session.py" in names and "argus_verify/fincen_xml.py" in names
        for name in names:
            assert archive.read(name) == (ROOT / name).read_bytes().replace(b"\r\n", b"\n"), name


def test_a_file_that_is_not_the_pinned_one_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "pyodide.mjs").write_bytes(b"something else")
    monkeypatch.setattr(build_browser_engine, "CACHE", tmp_path / "none")
    monkeypatch.setattr(build_browser_engine, "PYODIDE", (tmp_path / "").as_uri() + "/")
    with pytest.raises(SystemExit, match="not the file that was pinned"):
        build_browser_engine.pinned_file("pyodide.mjs", tmp_path)
    assert all(re.fullmatch(r"[0-9a-f]{64}", wanted) for wanted, _ in build_browser_engine.PINNED.values())


def test_the_example_is_up_to_date() -> None:
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_page_example.py"), "--check"], capture_output=True, text=True, check=False, timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_page_is_served_with_the_sites_own_rules(tmp_path: Path) -> None:
    for name, body in {"index.html": "<p>page</p>", "engine/current.json": "{}", "engine/0123456789abcdef/worker.js": "1", "assets/a.js": "2"}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(body, encoding="utf-8")
    (tmp_path.parent / "secret.txt").write_text("no", encoding="utf-8")
    server = make_server(tmp_path, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        def get(path: str) -> tuple[int, dict[str, str], bytes]:
            line = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
            line.request("GET", path)
            answer = line.getresponse()
            return answer.status, {k.lower(): v for k, v in answer.getheaders()}, answer.read()

        rules = _rules()
        assert get("/")[1]["content-security-policy"] == rules["/"]
        assert get("/workbench")[1]["content-security-policy"] == rules["everywhere"] and get("/workbench")[2] == b"<p>page</p>"
        worker = get("/engine/0123456789abcdef/worker.js")[1]
        assert worker["content-security-policy"] == rules["/engine/*"] and "immutable" in worker["cache-control"] and worker["content-type"].startswith("text/javascript")
        assert get("/engine/current.json")[1]["cache-control"] == "no-store"
        assert get("/engine/missing.js")[0] == 404 and get("/../secret.txt")[0] in (200, 404) and get("/../secret.txt")[2] != b"no"
    finally:
        server.shutdown()
        server.server_close()


def test_what_the_deployment_check_says_of_a_looser_page() -> None:
    from scripts.verify_deployment import HttpProbeResponse, _check_security_headers

    headers = public_site_config()["globalHeaders"]
    page = _rules()["/"]

    def complaints(rule: str, *, public_page: bool) -> list[str]:
        found: list[str] = []
        _check_security_headers(HttpProbeResponse(status=200, headers={k.lower(): v for k, v in {**headers, "Content-Security-Policy": rule}.items()}, body=b""), "/", found, public_page=public_page)
        return [f for f in found if f.startswith("CSP_VIOLATION")]

    assert complaints(page, public_page=True) == [] and complaints(headers["Content-Security-Policy"], public_page=False) == []
    assert complaints(page, public_page=False)  # only the public page may compile code
    assert complaints(page.replace("'wasm-unsafe-eval'", "'wasm-unsafe-eval' 'unsafe-eval'"), public_page=True)
    assert complaints(page.replace("trusted-types argus-engine", "trusted-types *"), public_page=True)
    assert json.dumps(headers)
