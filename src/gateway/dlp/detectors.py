"""Find candidate matches for one rule in normalized text (PROJECT_SPEC.md section 5.1).

Returns spans in the *normalized* text; the engine maps them back to the original.
"""

from gateway.dlp.policy import Rule
from gateway.dlp.validators import VALIDATORS

Span = tuple[int, int]


def _shorter_valid(rule: Rule, check, text: str, start: int, end: int) -> Span | None:
    """Retry a failed greedy candidate with shorter ends at real word boundaries.

    Catches a valid card followed by more digits, e.g. "4111 1111 1111 1111 123".
    """
    for cut in range(end - 1, start, -1):
        if text[cut - 1].isalnum() and not text[cut].isalnum():
            m = rule.regex.match(text, start, cut)
            if m and m.end() == cut and check(m.group(0)):
                return m.span()
    return None


def _regex_spans(rule: Rule, text: str) -> list[Span]:
    check = VALIDATORS[rule.validator] if rule.validator else None
    spans: list[Span] = []
    pos = 0
    while (m := rule.regex.search(text, pos)) is not None:
        if m.end() == m.start():
            pos = m.end() + 1
            continue
        if check is None or check(m.group(0)):
            spans.append(m.span())
            pos = m.end()
        elif hit := _shorter_valid(rule, check, text, m.start(), m.end()):
            spans.append(hit)
            pos = hit[1]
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
