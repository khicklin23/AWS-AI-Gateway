import io
import json

import pytest

from gateway.decision_log import FIELDS, build_record, emit, sha256_hex, stage_summary
from gateway.dlp.engine import inspect
from gateway.dlp.policy import load_policy

FORBIDDEN_KEYS = {"prompt", "response", "answer", "text", "matched", "values", "api_key"}


def test_schema_keys_present_and_nothing_else():
    rec = build_record(request_id="r1", stage="dev")
    assert set(rec) == set(FIELDS)
    assert rec["schema"] == "aigw.decision.v1"
    assert rec["ts"].endswith("+00:00")


def test_forbidden_fields_rejected():
    for key in FORBIDDEN_KEYS:
        with pytest.raises(ValueError):
            build_record(**{key: "x"})
    assert not FORBIDDEN_KEYS & set(FIELDS)


def test_unreached_stages_marked_skipped():
    rec = build_record()
    assert rec["egress"] == {"action": "skipped", "rules": [], "counts": {}}


def test_stage_summary_has_no_text():
    prompt = "customer SSN 123-45-6789 called"
    v = inspect(prompt, "inbound", load_policy())
    summary = stage_summary(v)
    assert summary == {"action": "redact", "rules": ["SSN_001"], "counts": {"SSN": 1}}
    assert "123-45-6789" not in json.dumps(summary)


def test_emit_writes_one_json_line_without_raw_values():
    prompt = "Is card 4111 1111 1111 1111 still active?"
    v = inspect(prompt, "inbound", load_policy())
    rec = build_record(
        request_id="r1",
        prompt_chars=len(prompt),
        prompt_sha256=sha256_hex(prompt),
        inbound=stage_summary(v),
    )
    buf = io.StringIO()
    emit(rec, buf)
    out = buf.getvalue()
    assert out.count("\n") == 1
    assert json.loads(out)["inbound"]["counts"] == {"CARD": 1}
    assert "4111" not in out
    assert "still active" not in out


def test_sha256_hex():
    assert sha256_hex("abc") == ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert sha256_hex(None) is None
