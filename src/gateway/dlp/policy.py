"""Load and schema-validate the DLP policy (PROJECT_SPEC.md section 5.3).

Any problem raises PolicyError. The handler loads the policy at cold start, so a
bad policy file stops the function from starting (fail closed).
"""

import json
import re
from dataclasses import dataclass, replace
from pathlib import Path

from gateway.dlp.validators import VALIDATORS

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy" / "policy.json"

DIRECTIONS = ("inbound", "egress", "outbound")
ACTIONS = ("block", "redact", "alert")
ACTION_RANK = {"alert": 0, "redact": 1, "block": 2}  # strictest wins
SEVERITIES = ("low", "medium", "high", "critical")  # ascending
RULE_TYPES = ("regex", "keyword", "canary", "size")
FLAGS = {"IGNORECASE": re.IGNORECASE, "MULTILINE": re.MULTILINE, "DOTALL": re.DOTALL}

_TOP_KEYS = {"version", "defaults", "groups", "rules", "group_overrides", "tokenize", "rehydrate"}
_DEFAULT_KEYS = {"max_prompt_chars", "on_error"}
_RULE_REQUIRED = {"id", "name", "type", "directions", "action", "severity"}
_RULE_OPTIONAL = {"pattern", "keywords", "flags", "validator", "redact_label", "owasp"}
_ID_RE = re.compile(r"^[A-Z]+_\d{3}$")
_LABEL_RE = re.compile(r"^[A-Z][A-Z_]*$")
_GROUP_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    type: str
    directions: frozenset[str]
    action: str
    severity: str
    regex: re.Pattern | None = None
    validator: str | None = None
    redact_label: str | None = None
    owasp: str | None = None

    @property
    def label(self) -> str:
        """Type reported in matches/counts and used in redaction placeholders."""
        return self.redact_label or self.id

    @property
    def severity_rank(self) -> int:
        return SEVERITIES.index(self.severity)


@dataclass(frozen=True)
class Policy:
    version: int
    max_prompt_chars: int
    on_error: str
    rules: tuple[Rule, ...]
    # Every group the policy and doc_access.json may name (PROJECT_SPEC.md 12.3, 13.2).
    groups: tuple[str, ...] = ()
    # ((group, ((rule_id, action), ...)), ...), sorted for determinism.
    group_overrides: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()
    # Redact labels that become reversible placeholders (PROJECT_SPEC.md 13.3).
    tokenize: tuple[str, ...] = ()
    # ((group, (label, ...)), ...): labels each group may see restored in answers.
    rehydrate: tuple[tuple[str, tuple[str, ...]], ...] = ()

    def rehydrate_labels(self, groups=()) -> frozenset[str]:
        """Union over the caller's groups; no groups (API key path) -> nothing restored."""
        allowed = dict(self.rehydrate)
        return frozenset(label for g in set(groups) if g in allowed for label in allowed[g])

    def rules_for(self, direction: str) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if direction in r.directions)

    def effective_rules(self, direction: str, groups=()) -> tuple[Rule, ...]:
        """Rules for a direction with per-group actions applied (PROJECT_SPEC.md 12.3).

        Each known group contributes its override for a rule, or the base action if it
        has none; the strictest contribution wins. No known groups -> base policy.
        """
        overrides = {g: dict(rules) for g, rules in self.group_overrides}
        known = sorted({g for g in groups if g in overrides})
        base = self.rules_for(direction)
        if not known:
            return base
        out = []
        for rule in base:
            actions = [overrides[g].get(rule.id, rule.action) for g in known]
            effective = max(actions, key=ACTION_RANK.__getitem__)
            out.append(rule if effective == rule.action else replace(rule, action=effective))
        return tuple(out)


def _fail(msg: str):
    raise PolicyError(msg)


def _build_rule(raw: dict) -> Rule:
    if not isinstance(raw, dict):
        _fail("rule must be an object")
    rid = raw.get("id", "<missing id>")
    keys = set(raw)
    if missing := _RULE_REQUIRED - keys:
        _fail(f"{rid}: missing keys {sorted(missing)}")
    if unknown := keys - _RULE_REQUIRED - _RULE_OPTIONAL:
        _fail(f"{rid}: unknown keys {sorted(unknown)}")
    if not isinstance(rid, str) or not _ID_RE.match(rid):
        _fail(f"{rid}: id must look like ABC_001")
    if not isinstance(raw["name"], str) or not raw["name"]:
        _fail(f"{rid}: name must be a non-empty string")

    rtype = raw["type"]
    if rtype not in RULE_TYPES:
        _fail(f"{rid}: unknown type {rtype!r}")
    directions = raw["directions"]
    if (
        not isinstance(directions, list)
        or not directions
        or any(d not in DIRECTIONS for d in directions)
        or len(set(directions)) != len(directions)
    ):
        _fail(f"{rid}: directions must be a non-empty list of {DIRECTIONS}")
    if raw["action"] not in ACTIONS:
        _fail(f"{rid}: action must be one of {ACTIONS}")
    if raw["severity"] not in SEVERITIES:
        _fail(f"{rid}: severity must be one of {SEVERITIES}")

    label = raw.get("redact_label")
    if label is not None and (not isinstance(label, str) or not _LABEL_RE.match(label)):
        _fail(f"{rid}: redact_label must be UPPER_SNAKE")
    if raw["action"] == "redact" and label is None:
        _fail(f"{rid}: redact rules need redact_label")
    validator = raw.get("validator")
    if validator is not None and validator not in VALIDATORS:
        _fail(f"{rid}: unknown validator {validator!r}")
    owasp = raw.get("owasp")
    if owasp is not None and not re.fullmatch(r"LLM\d{2}", str(owasp)):
        _fail(f"{rid}: owasp must look like LLM01")

    flags = raw.get("flags", [])
    if not isinstance(flags, list) or any(f not in FLAGS for f in flags):
        _fail(f"{rid}: flags must be a list of {sorted(FLAGS)}")
    flag_bits = 0
    for f in flags:
        flag_bits |= FLAGS[f]

    regex = None
    if rtype == "regex":
        if "keywords" in raw or not isinstance(raw.get("pattern"), str) or not raw["pattern"]:
            _fail(f"{rid}: regex rules need a pattern and no keywords")
        try:
            regex = re.compile(raw["pattern"], flag_bits)
        except re.error as exc:
            _fail(f"{rid}: bad regex: {exc}")
    elif rtype == "keyword":
        kws = raw.get("keywords")
        if "pattern" in raw or not isinstance(kws, list) or not kws:
            _fail(f"{rid}: keyword rules need a non-empty keywords list and no pattern")
        if any(not isinstance(k, str) or not k.strip() for k in kws):
            _fail(f"{rid}: keywords must be non-empty strings")
        # Keyword rules match case-insensitively on whole words (section 5.2, step 5).
        alts = "|".join(re.escape(k.strip().lower()) for k in sorted(kws))
        regex = re.compile(rf"\b(?:{alts})\b", re.IGNORECASE)
    else:
        if "pattern" in raw or "keywords" in raw or validator is not None:
            _fail(f"{rid}: {rtype} rules take no pattern, keywords or validator")
        expected = ["outbound"] if rtype == "canary" else ["inbound"]
        if directions != expected:
            _fail(f"{rid}: {rtype} rules only apply to {expected}")

    return Rule(
        id=rid,
        name=raw["name"],
        type=rtype,
        directions=frozenset(directions),
        action=raw["action"],
        severity=raw["severity"],
        regex=regex,
        validator=validator,
        redact_label=label,
        owasp=owasp,
    )


def build_policy(data: dict) -> Policy:
    if not isinstance(data, dict):
        _fail("policy must be a JSON object")
    if unknown := set(data) - _TOP_KEYS:
        _fail(f"unknown top-level keys {sorted(unknown)}")
    if data.get("version") != 1:
        _fail("version must be 1")

    defaults = data.get("defaults")
    if not isinstance(defaults, dict) or set(defaults) != _DEFAULT_KEYS:
        _fail(f"defaults must have exactly {sorted(_DEFAULT_KEYS)}")
    max_chars = defaults["max_prompt_chars"]
    if not isinstance(max_chars, int) or isinstance(max_chars, bool) or max_chars <= 0:
        _fail("max_prompt_chars must be a positive integer")
    if defaults["on_error"] != "block":
        _fail("on_error must be 'block' (fail closed)")

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        _fail("rules must be a non-empty list")
    rules = [_build_rule(r) for r in raw_rules]
    ids = [r.id for r in rules]
    if dupes := sorted({i for i in ids if ids.count(i) > 1}):
        _fail(f"duplicate rule ids {dupes}")

    groups = _build_groups(data.get("groups", []))
    tokenize = _build_tokenize(data.get("tokenize", []), rules)
    return Policy(
        version=1,
        max_prompt_chars=max_chars,
        on_error="block",
        rules=tuple(sorted(rules, key=lambda r: r.id)),
        groups=groups,
        group_overrides=_build_overrides(
            data.get("group_overrides", {}), {r.id: r for r in rules}, groups
        ),
        tokenize=tokenize,
        rehydrate=_build_rehydrate(data.get("rehydrate", {}), groups, tokenize),
    )


# Credentials must stay irreversible even if a label is listed by mistake.
_NEVER_TOKENIZE = {"AWS_KEY", "AWS_SECRET", "PRIVATE_KEY"}


def _build_tokenize(raw, rules: list[Rule]) -> tuple[str, ...]:
    labels = {r.redact_label for r in rules if r.redact_label}
    if not isinstance(raw, list) or any(not isinstance(x, str) for x in raw):
        _fail("tokenize must be a list of redact labels")
    if unknown := sorted(set(raw) - labels):
        _fail(f"tokenize: unknown labels {unknown}")
    if banned := sorted(set(raw) & _NEVER_TOKENIZE):
        _fail(f"tokenize: credentials can never be reversible {banned}")
    return tuple(sorted(set(raw)))


def _build_rehydrate(raw, groups: tuple[str, ...], tokenize: tuple[str, ...]):
    if not isinstance(raw, dict):
        _fail("rehydrate must be an object")
    out = []
    for group in sorted(raw):
        if group not in groups:
            _fail(f"rehydrate: group {group!r} is not listed in groups")
        labels = raw[group]
        if not isinstance(labels, list) or not labels:
            _fail(f"rehydrate.{group}: must be a non-empty list")
        if bad := sorted(set(labels) - set(tokenize)):
            _fail(f"rehydrate.{group}: labels not in tokenize {bad}")
        out.append((group, tuple(sorted(set(labels)))))
    return tuple(out)


def _build_groups(raw) -> tuple[str, ...]:
    if not isinstance(raw, list) or any(not isinstance(g, str) for g in raw):
        _fail("groups must be a list of strings")
    if bad := [g for g in raw if not _GROUP_RE.match(g)]:
        _fail(f"groups: bad group names {bad}")
    if len(set(raw)) != len(raw):
        _fail("groups: duplicate names")
    return tuple(sorted(raw))


def _build_overrides(raw, rules: dict[str, Rule], groups: tuple[str, ...]):
    if not isinstance(raw, dict):
        _fail("group_overrides must be an object")
    out = []
    for group in sorted(raw):
        if group not in groups:
            _fail(f"group_overrides: group {group!r} is not listed in groups")
        entries = raw[group]
        if not isinstance(entries, dict) or not entries:
            _fail(f"group_overrides.{group}: must be a non-empty object")
        for rid, action in entries.items():
            if rid not in rules:
                _fail(f"group_overrides.{group}: unknown rule {rid!r}")
            if action not in ACTIONS:
                _fail(f"group_overrides.{group}.{rid}: action must be one of {ACTIONS}")
            if action == "redact" and rules[rid].redact_label is None:
                _fail(f"group_overrides.{group}.{rid}: redact needs a rule with redact_label")
        out.append((group, tuple(sorted(entries.items()))))
    return tuple(out)


def load_policy(path: str | Path = DEFAULT_POLICY_PATH) -> Policy:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"cannot read policy: {exc}") from exc
    return build_policy(data)
