"""Text normalization so simple obfuscation doesn't defeat the rules.

Attackers often hide instructions with zero-width characters, full-width
Unicode, leetspeak, extra whitespace, or base64. We scan a normalized copy of
the prompt (and any decoded base64 payloads) rather than the raw text.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata

ZERO_WIDTH = re.compile(r"[​‌‍⁠﻿­]")
WHITESPACE = re.compile(r"\s+")
B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

# Only applied inside words that mix letters and digits, so "2024" stays "2024".
LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
LEET_WORD = re.compile(r"\b(?=\w*[a-z])(?=\w*[0-9@$])[a-z0-9@$]+\b")


def has_zero_width(text: str) -> bool:
    return bool(ZERO_WIDTH.search(text))


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH.sub("", text)
    text = text.lower()
    text = LEET_WORD.sub(lambda m: m.group(0).translate(LEET_MAP), text)
    # "i g n o r e" -> "ignore": collapse runs of single letters separated by spaces
    text = re.sub(r"\b(?:[a-z] ){3,}[a-z]\b", lambda m: m.group(0).replace(" ", ""), text)
    return WHITESPACE.sub(" ", text).strip()


def decode_base64_segments(text: str, max_segments: int = 5) -> list[str]:
    """Return printable decodings of base64-looking substrings."""
    decoded: list[str] = []
    for match in B64_CANDIDATE.finditer(text):
        if len(decoded) >= max_segments:
            break
        chunk = match.group(0)
        padded = chunk + "=" * (-len(chunk) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            candidate = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(c.isprintable() or c.isspace() for c in candidate) / max(len(candidate), 1)
        if printable > 0.95 and re.search(r"[a-zA-Z]{3,}", candidate):
            decoded.append(candidate)
    return decoded
