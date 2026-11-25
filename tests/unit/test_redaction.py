import json

from gateway.dlp.engine import inspect
from gateway.dlp.policy import DEFAULT_POLICY_PATH, build_policy, load_policy

POLICY = load_policy()


def run(text, direction="inbound"):
    return inspect(text, direction, POLICY)


def test_multiple_matches_of_one_type():
    v = run("SSNs: 123-45-6789 and 219-09-9999.")
    assert v.text == "SSNs: [REDACTED:SSN] and [REDACTED:SSN]."
    assert v.counts == {"SSN": 2}


def test_multiple_types_keep_surrounding_text():
    v = run("Card 4111 1111 1111 1111, SSN 123-45-6789, thanks!")
    assert v.text == "Card [REDACTED:CARD], SSN [REDACTED:SSN], thanks!"
    assert v.counts == {"CARD": 1, "SSN": 1}
    assert v.rules == ["CARD_001", "SSN_001"]


def test_outbound_mix_in_position():
    v = run("Email jane.doe@example.com or call (314) 555-0142; SSN 123-45-6789.", "outbound")
    assert v.text == ("Email [REDACTED:EMAIL] or call [REDACTED:PHONE]; SSN [REDACTED:SSN].")


def test_match_at_start_and_end():
    assert run("123-45-6789").text == "[REDACTED:SSN]"
    assert run("123-45-6789 x 219-09-9999").text == "[REDACTED:SSN] x [REDACTED:SSN]"


def test_rest_of_original_preserved_byte_for_byte():
    # Normalization collapses whitespace and strips zero-width chars for detection,
    # but untouched parts of the user's text must come back exactly as sent.
    original = "Hi​  there,\n\ncard:  4111 1111 1111 1111\t\tbye"
    v = run(original)
    assert v.text == "Hi​  there,\n\ncard:  [REDACTED:CARD]\t\tbye"


def test_card_followed_by_more_digits():
    v = run("card 4111 1111 1111 1111 123 exp 12/27")
    assert v.text == "card [REDACTED:CARD] 123 exp 12/27"


def test_card_preceded_by_digits():
    v = run("order 12 4111 1111 1111 1111")
    assert v.text == "order 12 [REDACTED:CARD]"


def _policy_with_overlapping_rules():
    with open(DEFAULT_POLICY_PATH, encoding="utf-8") as fh:
        data = json.load(fh)
    for rid, label, kw in [
        ("KW_001", "PROJECT", "acme falcon"),
        ("KW_002", "CODENAME", "falcon x"),
    ]:
        data["rules"].append(
            {
                "id": rid,
                "name": rid.lower(),
                "type": "keyword",
                "directions": ["inbound"],
                "keywords": [kw],
                "action": "redact",
                "redact_label": label,
                "severity": "low",
            }
        )
    return build_policy(data)


def test_overlapping_matches_merge_into_one_placeholder():
    v = inspect("status of acme falcon x today", "inbound", _policy_with_overlapping_rules())
    # Spans "acme falcon" and "falcon x" overlap: one placeholder, earliest match's label.
    assert v.text == "status of [REDACTED:PROJECT] today"
    assert v.counts == {"PROJECT": 1, "CODENAME": 1}


def test_redaction_is_idempotent_on_its_output():
    once = run("SSN 123-45-6789").text
    assert run(once).action == "allow"
