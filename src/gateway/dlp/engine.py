"""inspect(text, direction, policy) -> Verdict (PROJECT_SPEC.md sections 5.1 and 5.6).

Deterministic: no I/O, no randomness, no clock. Same input + same policy => same Verdict.
"""

from dataclasses import dataclass, field

from gateway.dlp import detectors
from gateway.dlp.normalize import normalize
from gateway.dlp.policy import DIRECTIONS, Policy, Rule
from gateway.dlp.tokens import TokenMap


@dataclass(frozen=True)
class Match:
    rule_id: str
    type: str
    count: int


@dataclass(frozen=True)
class Verdict:
    action: str  # "allow" | "redact" | "block"
    reason_code: str | None
    matches: tuple[Match, ...]
    text: str  # redacted text when action == "redact", otherwise the original
    # Per-request placeholder map after this call; None when tokenization is off.
    tokens: TokenMap | None = field(default=None, repr=False)

    @property
    def rules(self) -> list[str]:
        return [m.rule_id for m in self.matches]

    @property
    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for m in self.matches:
            out[m.type] = out.get(m.type, 0) + m.count
        return out


def _placeholder(label: str) -> str:
    return f"[REDACTED:{label}]"


def _redact(
    original: str,
    hits: list[tuple[int, int, Rule]],
    tokens: TokenMap | None = None,
    tokenize: tuple[str, ...] = (),
) -> tuple[str, TokenMap | None]:
    """Merge overlapping original-text spans, then replace right to left.

    With a token map, tokenized labels get <LABEL_n> placeholders, numbered left to right.
    A merged span covering more than one label stays irreversible: its text is not one value.
    """
    # Earliest start first; for equal starts the longer span wins; then rule id.
    ordered = sorted(hits, key=lambda h: (h[0], -h[1], h[2].id))
    merged: list[list] = []
    for start, end, rule in ordered:
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
            merged[-1][3].add(rule.label)
        else:
            merged.append([start, end, rule.label, {rule.label}])
    replacements = []
    for start, end, label, labels in merged:
        if tokens is not None and label in tokenize and len(labels) == 1:
            tokens, text = tokens.issue(label, original[start:end])
        else:
            text = _placeholder(label)
        replacements.append((start, end, text))
    out = original
    for start, end, text in reversed(replacements):
        out = out[:start] + text + out[end:]
    return out, tokens


def inspect(
    text: str,
    direction: str,
    policy: Policy,
    *,
    canary: str | None = None,
    groups: tuple[str, ...] | frozenset[str] = (),
    tokens: TokenMap | None = None,
) -> Verdict:
    if direction not in DIRECTIONS:
        raise ValueError(f"unknown direction {direction!r}")
    if not isinstance(text, str):
        raise TypeError("text must be a str")

    norm = normalize(text)
    found: list[tuple[Rule, list[tuple[int, int]]]] = []
    for rule in policy.effective_rules(direction, groups):  # sorted by id
        spans = detectors.find(
            rule,
            norm.text,
            original_len=len(text),
            max_chars=policy.max_prompt_chars,
            canary=canary,
        )
        if spans:
            found.append((rule, spans))

    matches = tuple(Match(r.id, r.label, len(spans)) for r, spans in found)

    blockers = [r for r, _ in found if r.action == "block"]
    if blockers:
        top = min(blockers, key=lambda r: (-r.severity_rank, r.id))
        return Verdict("block", top.id, matches, text, tokens)

    redactors = [(r, spans) for r, spans in found if r.action == "redact"]
    if redactors:
        hits = [
            (*norm.to_original(s, e), rule) for rule, spans in redactors for s, e in spans if e > s
        ]
        redacted, tokens = _redact(text, hits, tokens, policy.tokenize)
        return Verdict("redact", None, matches, redacted, tokens)

    # Only "alert" matches (or none): allowed, with matches kept for the log.
    return Verdict("allow", None, matches, text, tokens)
