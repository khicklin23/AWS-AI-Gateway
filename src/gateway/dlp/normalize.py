"""Text normalization before detection (PROJECT_SPEC.md section 5.2).

Detection runs on the normalized text; redaction runs on the original text.
`Normalized.to_original()` maps a span of the normalized text back to the
original, so redactions keep the rest of the user's content intact.
"""

import unicodedata
from dataclasses import dataclass

ZERO_WIDTH = frozenset({"​", "‌", "‍", "⁠", "﻿"})

# Cyrillic letters commonly swapped in for Latin ones to dodge keyword rules.
HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X",
}  # fmt: skip


@dataclass(frozen=True)
class Normalized:
    original: str
    text: str
    # spans[i] is the (start, end) slice of `original` that produced text[i].
    spans: tuple[tuple[int, int], ...]

    def to_original(self, start: int, end: int) -> tuple[int, int]:
        if start >= end:
            pos = self.spans[start][0] if start < len(self.spans) else len(self.original)
            return pos, pos
        return self.spans[start][0], self.spans[end - 1][1]


def _clusters(text: str):
    """Yield (start, end) of each base character plus its combining marks."""
    i, n = 0, len(text)
    while i < n:
        j = i + 1
        while j < n and unicodedata.combining(text[j]):
            j += 1
        yield i, j
        i = j


def normalize(text: str) -> Normalized:
    out: list[str] = []
    spans: list[tuple[int, int]] = []
    for start, end in _clusters(text):
        for ch in unicodedata.normalize("NFKC", text[start:end]):
            if ch in ZERO_WIDTH:
                continue
            ch = HOMOGLYPHS.get(ch, ch)
            if ch.isspace():
                if out and out[-1] == " ":
                    # Extend the previous space's span to cover the whole run.
                    spans[-1] = (spans[-1][0], end)
                    continue
                ch = " "
            out.append(ch)
            spans.append((start, end))
    return Normalized(text, "".join(out), tuple(spans))
