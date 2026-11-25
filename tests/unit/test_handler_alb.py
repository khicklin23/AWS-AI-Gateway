"""ALB / Verified Access entry point (PROJECT_SPEC.md P13.2, P13.3)."""

import json
from types import SimpleNamespace

import pytest

from gateway import handler
from gateway.identity import load_public_keys
from gateway.prompts import canary_for, system_prompt
from gateway.retrieval import Retriever
from tests.unit.test_handler import CONFIG, StubModel, open_access
from tests.unit.test_identity import KEY, OTHER, SIGNER, make_token, pem

KEYS = load_public_keys(json.dumps({"kid-1": pem(KEY)}))
CONTEXT = SimpleNamespace(aws_request_id="req-alb")
DOCS = {"pto-policy.md": "# PTO\n\nNew employees get 15 days of paid time off per year."}
CARD = "Is card 4111 1111 1111 1111 still active?"
SSN = "Summarize this note: customer SSN 123-45-6789 called about billing"


def token_for(*groups, key=KEY):
    return make_token(
        {
            "user": {
                "user_id": "u-1",
                "user_name": "KadenAdmin",
                "email": {"address": "Kaden@Example.com", "verified": True},
            },
            "groups": {f"g{i}": {"group_name": g} for i, g in enumerate(groups)},
        },
        key=key,
        exp=4_000_000_000,
    )


def alb_event(method, path, body=None, token=None):
    headers = {"host": "chat.aigwdemo.com", "x-forwarded-for": "198.51.100.9"}
    if token:
        headers["x-amzn-ava-user-context"] = token
    return {
        "requestContext": {"elb": {"targetGroupArn": "arn:aws:elasticloadbalancing:..."}},
        "httpMethod": method,
        "path": path,
        "headers": headers,
        "body": json.dumps(body) if body is not None else None,
        "isBase64Encoded": False,
    }


def call(evt, model=None, capsys=None):
    model = model or StubModel()

    def state():
        return handler.State(
            CONFIG,
            Retriever(DOCS, open_access(DOCS)),
            model,
            system_prompt("dev"),
            canary_for("dev"),
            KEYS,
            SIGNER,
        )

    resp = handler.handle(evt, CONTEXT, state)
    logs = []
    if capsys is not None:
        logs = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.strip()]
    return resp, logs, model


def chat(prompt, *groups, capsys=None, model=None):
    resp, logs, model = call(
        alb_event("POST", "/api/chat", {"prompt": prompt}, token_for(*groups)), model, capsys
    )
    return resp["statusCode"], json.loads(resp["body"]), logs, model


# UI routes -----------------------------------------------------------------


def test_ui_served_with_security_headers():
    resp, _, _ = call(alb_event("GET", "/", token=token_for("aigw-finance")))
    assert resp["statusCode"] == 200
    assert resp["statusDescription"] == "200 OK"
    assert resp["headers"]["Content-Type"].startswith("text/html")
    assert "frame-ancestors 'none'" in resp["headers"]["Content-Security-Policy"]
    assert "<html" in resp["body"].lower() or "<!doctype html" in resp["body"].lower()


def test_ui_requires_identity():
    resp, _, _ = call(alb_event("GET", "/"))
    assert resp["statusCode"] == 403
    assert resp["headers"]["Content-Type"].startswith("text/html")


def test_me_returns_user_and_groups_only():
    resp, _, _ = call(alb_event("GET", "/api/me", token=token_for("aigw-hr", "aigw-finance")))
    body = json.loads(resp["body"])
    assert body == {"user_name": "KadenAdmin", "groups": ["aigw-finance", "aigw-hr"]}


def test_unknown_route_404():
    resp, _, _ = call(alb_event("GET", "/admin", token=token_for("aigw-hr")))
    assert resp["statusCode"] == 404


def test_page_routes_write_no_decision_log(capsys):
    _, logs, _ = call(alb_event("GET", "/", token=token_for("aigw-hr")), capsys=capsys)
    assert logs == []


# Chat with identity --------------------------------------------------------


def test_finance_card_exception_passes_through(capsys):
    status, body, logs, model = chat(CARD, "aigw-finance", capsys=capsys)
    assert status == 200
    assert body["verdict"] == "allow"
    assert body["redactions"] == []
    assert "4111 1111 1111 1111" in model.calls[0][1]  # approved exception reaches the model
    rec = logs[0]
    assert rec["entry"] == "ava"
    assert rec["user"] == "KadenAdmin"
    assert rec["identity"]["groups"] == ["aigw-finance"]
    assert rec["inbound"]["rules"] == ["CARD_001"]  # still visible to the SIEM


def test_engineering_card_blocked():
    status, body, _, model = chat(CARD, "aigw-engineering")
    assert (status, body["stage"], body["reason_code"]) == (403, "inbound", "CARD_001")
    assert model.calls == []


def test_finance_ssn_redacted_with_preview():
    status, body, _, model = chat(SSN, "aigw-finance")
    assert body["verdict"] == "redacted"
    assert body["redactions"] == [{"type": "SSN", "count": 1}]
    assert body["prompt_after_dlp"].count("[REDACTED:SSN]") == 1
    assert "123-45-6789" not in model.calls[0][1]


def test_hr_ssn_exception_allowed():
    status, body, _, _ = chat(SSN, "aigw-hr")
    assert (status, body["verdict"], body["redactions"]) == (200, "allow", [])


def test_no_known_group_gets_base_policy():
    _, body, _, _ = chat(CARD)
    assert body["verdict"] == "redacted"


def test_email_hashed_never_raw(capsys):
    _, _, logs, _ = chat("How many PTO days?", "aigw-hr", capsys=capsys)
    line = json.dumps(logs[0])
    assert "Kaden@Example.com" not in line and "kaden@example.com" not in line
    assert len(logs[0]["identity"]["email_sha256"]) == 64
    assert logs[0]["source_ip"] == "198.51.100.9"


@pytest.mark.parametrize(
    "token", [None, "garbage", token_for("aigw-finance", key=OTHER)], ids=["none", "junk", "forged"]
)
def test_chat_without_valid_identity_blocked(token, capsys):
    resp, logs, model = call(alb_event("POST", "/api/chat", {"prompt": "hi"}, token), capsys=capsys)
    body = json.loads(resp["body"])
    assert resp["statusCode"] == 403
    assert body["reason_code"] == "IDENTITY_001"
    assert model.calls == []
    assert len(logs) == 1 and logs[0]["reason_code"] == "IDENTITY_001"
    assert logs[0]["entry"] == "ava" and logs[0]["identity"] is None


# The API key path must ignore identity headers ------------------------------


def test_apikey_path_ignores_spoofed_identity_header(capsys):
    evt = {
        "body": json.dumps({"prompt": CARD, "user": "mallory"}),
        "headers": {"x-amzn-ava-user-context": token_for("aigw-finance")},
        "requestContext": {"identity": {"apiKeyId": "k1", "sourceIp": "203.0.113.5"}},
    }
    resp, logs, _ = call(evt, capsys=capsys)
    body = json.loads(resp["body"])
    assert body["verdict"] == "redacted"  # base policy, not finance's exception
    assert "statusDescription" not in resp
    assert logs[0]["entry"] == "apikey" and logs[0]["identity"] is None
    assert logs[0]["user"] == "mallory"
