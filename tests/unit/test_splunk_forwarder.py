"""Verified Access (OCSF) records are forwarded with emails hashed, never raw."""

import hashlib
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "splunk_forwarder", Path(__file__).parents[2] / "scripts" / "splunk_forwarder.py"
)
fwd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fwd)

EMAIL = "Someone@Example.com"
SHA = hashlib.sha256(EMAIL.lower().encode()).hexdigest()


def ava_event(record):
    return {"message": json.dumps(record), "timestamp": 1_795_728_490_040, "eventId": "1"}


GRANT = {
    "activity_name": "Access Grant",
    "time": "1795728490040",
    "actor": {"user": {"name": "KadenAdmin", "uid": "u-1", "email_addr": EMAIL}},
    "data": {
        "context": {
            "idc": {"user": {"user_id": "u-1", "email": {"address": EMAIL, "verified": True}}}
        }
    },
    "device": {"ip": "203.0.113.7"},
}


def test_ava_record_hashes_every_email():
    out = fwd.to_hec(ava_event(GRANT), "/aigw/dev/verified-access")
    assert out["sourcetype"] == "aigw:ava"
    assert out["host"] == "aigw-dev"
    assert EMAIL not in json.dumps(out) and EMAIL.lower() not in json.dumps(out)
    assert out["event"]["actor"]["user"]["email_sha256"] == SHA
    assert out["event"]["data"]["context"]["idc"]["user"]["email"]["address_sha256"] == SHA
    assert out["event"]["data"]["context"]["idc"]["user"]["email"]["verified"] is True
    assert out["time"] == 1_795_728_490.04


def test_unauthenticated_deny_has_no_actor_and_still_forwards():
    deny = {
        "activity_name": "Access Deny",
        "time": "1795722373786",
        "actor": None,
        "src_endpoint": {"ip": "198.51.100.9"},
    }
    out = fwd.to_hec(ava_event(deny), "/aigw/dev/verified-access")
    assert out["event"]["activity_name"] == "Access Deny"


def test_decision_records_unchanged():
    rec = {"schema": "aigw.decision.v1", "ts": "2026-11-26T20:00:00+00:00", "stage": "dev"}
    out = fwd.to_hec(
        {"message": json.dumps(rec), "timestamp": 0, "eventId": "x"}, "/aigw/dev/decisions"
    )
    assert out["sourcetype"] == "aigw:decision" and out["event"] == rec


def test_groups_per_stage():
    assert fwd.log_groups("dev") == [
        ("/aigw/dev/decisions", '"aigw.decision.v1"'),
        ("/aigw/dev/verified-access", None),
    ]
