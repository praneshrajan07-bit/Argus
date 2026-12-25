"""FinCEN's own schema in a full XML Schema validator, for tests only: ARGUS itself never needs it."""
from __future__ import annotations

import importlib
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest

SCHEMAS = Path(__file__).parent / "fixtures" / "fincen_schema"


def _lxml() -> Any:
    """lxml, or a skipped test on a computer without it. The checks on GitHub must have it, so there it fails."""
    return importlib.import_module("lxml.etree") if os.environ.get("CI") else pytest.importorskip("lxml.etree")


@lru_cache(maxsize=1)
def _schema() -> Any:
    etree = _lxml()

    class Local(etree.Resolver):  # type: ignore[misc, name-defined]
        """The schema files point at web addresses, some of them dead. Read the copies beside this file instead."""

        def resolve(self, url: str, public_id: str, context: Any) -> Any:
            name = "FinCENReferenceCodes.xsd" if url.rstrip("/").endswith("codes") else url.replace("\\", "/").rsplit("/", 1)[-1]
            return self.resolve_filename(str(next(SCHEMAS.rglob(name))), context)

    parser = etree.XMLParser(load_dtd=False, no_network=True)
    parser.resolvers.add(Local())
    return etree.XMLSchema(etree.parse(str(SCHEMAS / "EFL_SARXBatchSchema.xsd"), parser))


def official_errors(xml: bytes) -> list[str]:
    """What a full validator says about the file, one line for each error. An empty list means it is valid."""
    etree = _lxml()
    schema = _schema()
    schema.validate(etree.fromstring(xml))
    return [f"line {entry.line}: {entry.message}" for entry in schema.error_log]
