"""Consistent pseudonymous tokens for sanitized evidence (SW-A, PORT-B, ...).

Tokens are assigned in order of first appearance, so the same input processed
in the same (frame) order always yields the same tokens; no secret key is
needed.  The value->token mapping lives only in memory and is never written:
reports carry tokens, never the identifiers themselves.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Hashable


def _letters(n: int) -> str:
    """0 -> A, 25 -> Z, 26 -> AA, ..."""
    s = ""
    n += 1
    while n:
        n, rem = divmod(n - 1, 26)
        s = chr(ord("A") + rem) + s
    return s


class Tokenizer:
    def __init__(self) -> None:
        self._maps: dict[str, dict[Hashable, str]] = defaultdict(dict)

    def token(self, namespace: str, value: Hashable) -> str | None:
        if value is None:
            return None
        mapping = self._maps[namespace]
        if value not in mapping:
            mapping[value] = f"{namespace}-{_letters(len(mapping))}"
        return mapping[value]

    def count(self, namespace: str) -> int:
        return len(self._maps[namespace])
