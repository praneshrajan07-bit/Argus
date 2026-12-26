"""English number words and month names, shared by every module that reads prose.

Standard library only and free of other `argus_verify` imports, so the browser build can load it
without the signing libraries.
"""
from __future__ import annotations

import re

ONES: dict[str, int] = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
    "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
}
TENS: dict[str, int] = {
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
    "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
}
SCALES: dict[str, int] = {
    "hundred": 100,
    "thousand": 1_000,
    "million": 1_000_000,
    "billion": 1_000_000_000,
}
MONTHS: dict[str, int] = {
    "january": 1, "jan": 1, "february": 2, "feb": 2, "march": 3, "mar": 3,
    "april": 4, "apr": 4, "may": 5, "june": 6, "jun": 6, "july": 7, "jul": 7,
    "august": 8, "aug": 8, "september": 9, "sep": 9, "sept": 9,
    "october": 10, "oct": 10, "november": 11, "nov": 11, "december": 12, "dec": 12,
}


def parse_english_number(phrase: str) -> int | None:
    """Deterministically convert an English cardinal number phrase into an exact integer."""
    tokens = [t.lower() for t in re.split(r"[\s-]+", phrase.strip()) if t]
    if not tokens:
        return None
    total = 0
    current = 0
    saw_number = False
    for tok in tokens:
        if tok == "and":
            continue
        if tok in ONES:
            current += ONES[tok]
            saw_number = True
        elif tok in TENS:
            current += TENS[tok]
            saw_number = True
        elif tok == "hundred":
            current = (current or 1) * 100
            saw_number = True
        elif tok in ("thousand", "million", "billion"):
            scale = SCALES[tok]
            total += (current or 1) * scale
            current = 0
            saw_number = True
        else:
            return None
    return total + current if saw_number else None
