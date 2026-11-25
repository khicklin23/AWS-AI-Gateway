"""Find candidate matches for one rule in normalized text (PROJECT_SPEC.md section 5.1).

Returns spans in the *normalized* text; the engine maps them back to the original.
"""

from gateway.dlp.policy import Rule
from gateway.dlp.validators import VALIDATORS

Span = tuple[int, int]


def _regex_spans(rule: Rule, text: str) -> list[Span]:
    check = VALIDATORS[rule.validator] if rule.validator else None
    spans: list[Span] = []
    pos = 0
    while (m := rule.regex.search(text, pos)) is not None:
        if m.end() == m.start():
            pos = m.end() + 1
            continue
        if check is None or check(m.group(0)):
            spans.append((m.start(), m.end()))
            pos = m.end()
        else:
            # A greedy candidate that fails validation may hide a real hit that
            # starts later inside it (e.g. "12 4111 1111 1111 1111"), so step by one.
            pos = m.start() + 1
    return spans


def _canary_spans(canary: str | None, text: str) -> list[Span]:
    if not canary:
        return []
    needle, hay = canary.lower(), text.lower()
    spans: list[Span] = []
    pos = 0
    while (i := hay.find(needle, pos)) != -1:
        spans.append((i, i + len(needle)))
        pos = i + len(needle)
    return spans


def find(
    rule: Rule,
    text: str,
    *,
    original_len: int,
    max_chars: int,
    canary: str | None = None,
) -> list[Span]:
    if rule.type in ("regex", "keyword"):
        return _regex_spans(rule, text)
    if rule.type == "canary":
        return _canary_spans(canary, text)
    if rule.type == "size":
        return [(0, 0)] if original_len > max_chars else []
    raise ValueError(f"unknown rule type {rule.type!r}")
