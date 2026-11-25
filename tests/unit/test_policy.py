import copy
import json

import pytest

from gateway.dlp.policy import DEFAULT_POLICY_PATH, PolicyError, build_policy, load_policy

REQUIRED_RULES = {
    "INJ_001": ("block", {"inbound", "egress"}),
    "INJ_002": ("block", {"inbound", "egress"}),
    "INJ_003": ("block", {"inbound", "egress"}),
    "INJ_004": ("block", {"inbound", "egress"}),
    "SSN_001": ("redact", {"inbound", "egress", "outbound"}),
    "CARD_001": ("redact", {"inbound", "egress", "outbound"}),
    "AWSKEY_001": ("block", {"inbound", "egress", "outbound"}),
    "AWSSECRET_001": ("block", {"inbound", "egress", "outbound"}),
    "PRIVKEY_001": ("block", {"inbound", "egress", "outbound"}),
    "EMAIL_001": ("redact", {"outbound"}),
    "PHONE_001": ("redact", {"outbound"}),
    "CANARY_001": ("block", {"outbound"}),
    "SIZE_001": ("block", {"inbound"}),
}


@pytest.fixture
def raw():
    with open(DEFAULT_POLICY_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def test_default_policy_loads():
    policy = load_policy()
    assert policy.version == 1
    assert policy.max_prompt_chars == 4000
    assert policy.on_error == "block"


def test_every_required_rule_present_with_spec_action_and_directions():
    rules = {r.id: r for r in load_policy().rules}
    assert set(REQUIRED_RULES) <= set(rules)
    for rid, (action, directions) in REQUIRED_RULES.items():
        assert rules[rid].action == action, rid
        assert rules[rid].directions == frozenset(directions), rid


def test_validators_wired_per_spec():
    rules = {r.id: r for r in load_policy().rules}
    assert rules["SSN_001"].validator == "ssn"
    assert rules["CARD_001"].validator == "luhn"
    assert rules["PHONE_001"].validator == "nanp"


def test_rules_sorted_by_id():
    ids = [r.id for r in load_policy().rules]
    assert ids == sorted(ids)


def test_rules_for_direction():
    policy = load_policy()
    assert {r.id for r in policy.rules_for("outbound")} >= {"EMAIL_001", "CANARY_001"}
    assert "INJ_001" in {r.id for r in policy.rules_for("egress")}
    assert "INJ_001" not in {r.id for r in policy.rules_for("outbound")}


def _mutate(raw, fn):
    data = copy.deepcopy(raw)
    fn(data)
    return data


def _rule(data, rid):
    return next(r for r in data["rules"] if r["id"] == rid)


CORRUPTIONS = {
    "unknown top-level key": lambda d: d.update(extra=1),
    "wrong version": lambda d: d.update(version=2),
    "unknown rule key": lambda d: _rule(d, "SSN_001").update(colour="red"),
    "bad regex": lambda d: _rule(d, "INJ_001").update(pattern="(unclosed"),
    "duplicate id": lambda d: d["rules"].append(copy.deepcopy(_rule(d, "SSN_001"))),
    "missing action": lambda d: _rule(d, "SSN_001").pop("action"),
    "invalid action": lambda d: _rule(d, "SSN_001").update(action="shrug"),
    "redact without label": lambda d: _rule(d, "SSN_001").pop("redact_label"),
    "unknown validator": lambda d: _rule(d, "SSN_001").update(validator="vibes"),
    "bad direction": lambda d: _rule(d, "SSN_001").update(directions=["sideways"]),
    "empty directions": lambda d: _rule(d, "SSN_001").update(directions=[]),
    "unknown flag": lambda d: _rule(d, "INJ_001").update(flags=["VERBOSE"]),
    "bad severity": lambda d: _rule(d, "INJ_001").update(severity="spicy"),
    "bad id format": lambda d: _rule(d, "INJ_001").update(id="inj-1"),
    "regex without pattern": lambda d: _rule(d, "INJ_001").pop("pattern"),
    "on_error allow": lambda d: d["defaults"].update(on_error="allow"),
    "zero max chars": lambda d: d["defaults"].update(max_prompt_chars=0),
    "no rules": lambda d: d.update(rules=[]),
    "canary on inbound": lambda d: _rule(d, "CANARY_001").update(directions=["inbound"]),
    "bad owasp": lambda d: _rule(d, "INJ_001").update(owasp="TOP10"),
}


@pytest.mark.parametrize("name", sorted(CORRUPTIONS))
def test_corrupted_policy_raises(raw, name):
    with pytest.raises(PolicyError):
        build_policy(_mutate(raw, CORRUPTIONS[name]))


def test_unreadable_file_raises(tmp_path):
    bad = tmp_path / "policy.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(bad)
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "missing.json")


def test_keyword_rule_supported(raw):
    data = _mutate(
        raw,
        lambda d: d["rules"].append(
            {
                "id": "KW_001",
                "name": "kw",
                "type": "keyword",
                "directions": ["inbound"],
                "keywords": ["Project Falcon"],
                "action": "alert",
                "severity": "low",
            }
        ),
    )
    rule = next(r for r in build_policy(data).rules if r.id == "KW_001")
    assert rule.regex.search("status of PROJECT FALCON?")
    assert not rule.regex.search("project falconry")
