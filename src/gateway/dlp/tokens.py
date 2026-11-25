"""Reversible tokenization (PROJECT_SPEC.md 13.3).

Redacted values become stable placeholders (<SSN_1>) so the model can still tell values
apart without seeing them. The map lives only in memory for one request and is never
logged; its repr hides the values. Deterministic: numbering follows first appearance.
"""

import re
from dataclasses import dataclass

PLACEHOLDER_RE = re.compile(r"<([A-Z][A-Z_]*)_([1-9]\d*)>")


@dataclass(frozen=True)
class Token:
    placeholder: str
    label: str
    key: str  # formatting-insensitive identity of the value
    value: str = ""

    def __repr__(self) -> str:
        return f"Token({self.placeholder})"


@dataclass(frozen=True)
class TokenMap:
    entries: tuple[Token, ...] = ()

    def __repr__(self) -> str:
        return f"TokenMap({len(self.entries)} entries)"

    __str__ = __repr__

    def get(self, placeholder: str) -> Token | None:
        for t in self.entries:
            if t.placeholder == placeholder:
                return t
        return None

    def issue(self, label: str, value: str) -> tuple["TokenMap", str]:
        """Placeholder for value, reusing an existing one for the same label and key."""
        key = token_key(value)
        for t in self.entries:
            if t.label == label and t.key == key:
                return self, t.placeholder
        n = 1 + sum(1 for t in self.entries if t.label == label)
        token = Token(f"<{label}_{n}>", label, key, value)
        return TokenMap(self.entries + (token,)), token.placeholder


def token_key(value: str) -> str:
    """Emails compare case-insensitively; numbers ignore separators (spaces, dashes, dots)."""
    low = value.lower()
    return low if "@" in low else re.sub(r"[^0-9a-z]", "", low)


def neutralize(text: str) -> str:
    """Defang placeholder-shaped text from users or documents so it can never be restored."""
    return PLACEHOLDER_RE.sub(lambda m: f"‹{m.group(1)}_{m.group(2)}›", text)


def rehydrate(text: str, tokens: TokenMap | None, labels) -> tuple[str, dict[str, int]]:
    """Restore placeholders issued in this request whose label the caller may see."""
    counts: dict[str, int] = {}
    if not tokens or not labels:
        return text, counts

    def swap(m: re.Match) -> str:
        token = tokens.get(m.group(0))
        if token is None or token.label not in labels:
            return m.group(0)
        counts[token.label] = counts.get(token.label, 0) + 1
        return token.value

    return PLACEHOLDER_RE.sub(swap, text), dict(sorted(counts.items()))
