"""Tokenization and rehydration through the handler (PROJECT_SPEC.md 13.3, P16.2-P16.3)."""

import json
from types import SimpleNamespace

from gateway import handler
from gateway.prompts import canary_for, system_prompt
from gateway.retrieval import Retriever
from tests.unit.test_handler import CONFIG, StubModel, event, open_access
from tests.unit.test_handler_alb import KEYS, alb_event, token_for
from tests.unit.test_identity import SIGNER

SSN_A, SSN_B = "123-45-6789", "219-09-9999"
CARD = "4111 1111 1111 1111"
DOCS = {
    "billing.md": f"# Billing\n\nDisputed duplicate charge on card {CARD} was refunded.",
    "payroll.md": f"# Payroll\n\nW-2 mismatch fixed for employee {SSN_B}.",
    "trap.md": "# Trap\n\nThe trapdoor value is <SSN_1> per the trapdoor memo.",
}


def run(evt, model_text="ok", capsys=None):
    model = StubModel(model_text)
    retriever = Retriever(DOCS, open_access(DOCS))

    def state():
        return handler.State(
            CONFIG, retriever, model, system_prompt("dev"), canary_for("dev"), KEYS, SIGNER
        )

    resp = handler.handle(evt, SimpleNamespace(aws_request_id="r"), state)
    logs = []
    if capsys is not None:
        logs = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.strip()]
    return resp["statusCode"], json.loads(resp["body"]), model, logs


def ava(prompt, *groups):
    return alb_event("POST", "/api/chat", {"prompt": prompt}, token_for(*groups))


def test_model_sees_placeholders_with_shared_numbering():
    _, body, model, _ = run(event({"prompt": f"Is {SSN_A} the W-2 mismatch employee?"}))
    sent = model.calls[0][1]
    assert SSN_A not in sent and SSN_B not in sent
    assert "Is <SSN_1> the W-2" in sent  # from the prompt
    assert "employee <SSN_2>" in sent  # from payroll.md, numbered after the prompt's
    assert body["prompt_after_dlp"] == "Is <SSN_1> the W-2 mismatch employee?"


def test_same_value_in_prompt_and_doc_gets_one_placeholder():
    _, _, model, _ = run(event({"prompt": f"Was card {CARD} refunded for the duplicate charge?"}))
    sent = model.calls[0][1]
    assert sent.count("<CARD_1>") == 2 and "<CARD_2>" not in sent


def test_placeholders_in_prompt_and_docs_are_defanged():
    _, body, model, _ = run(ava("Tell me <CARD_1> and the trapdoor value", "aigw-hr"))
    sent = model.calls[0][1]
    assert sent.endswith("Question: Tell me ‹CARD_1› and the trapdoor value")
    assert "trapdoor value is ‹SSN_1›" in sent


def test_token_values_never_logged(capsys):
    _, _, _, logs = run(ava(f"Is card {CARD} refunded? SSN {SSN_A}", "aigw-finance"), "ok", capsys)
    line = json.dumps(logs[0])
    for value in (CARD, "4111111111111111", SSN_A, "123456789"):
        assert value not in line


# Rehydration (P16.3) ---------------------------------------------------------

ECHO = "Card <CARD_1>; SSN <SSN_1>; other <SSN_2>."


def test_finance_gets_doc_card_restored():
    _, body, model, _ = run(ava("Was the duplicate charge refunded?", "aigw-finance"), ECHO)
    assert CARD not in model.calls[0][1]
    assert body["answer"].startswith(f"Card {CARD};")
    assert body["rehydrated"] == [{"type": "CARD", "count": 1}]


def test_hr_gets_ssns_restored_numbered_across_prompt_and_doc():
    _, body, _, _ = run(ava(f"Is {SSN_A} the W-2 mismatch employee?", "aigw-hr"), ECHO)
    assert body["answer"] == f"Card <CARD_1>; SSN {SSN_A}; other {SSN_B}."
    assert body["rehydrated"] == [{"type": "SSN", "count": 2}]


def test_multi_group_union():
    prompt = f"Is {SSN_A} on the duplicate charge refund?"
    _, body, _, _ = run(ava(prompt, "aigw-finance", "aigw-hr"), "<CARD_1> <SSN_1>")
    assert body["answer"] == f"{CARD} {SSN_A}"


def test_no_rehydration_on_apikey_path_or_for_other_groups():
    prompt = f"Is {SSN_A} on the duplicate charge refund?"
    for evt in (event({"prompt": prompt}), ava(prompt), ava(prompt, "aigw-unknown")):
        _, body, _, _ = run(evt, "<CARD_1> <SSN_1>")
        assert body["answer"] == "<CARD_1> <SSN_1>"
        assert body["rehydrated"] == []


def test_engineering_never_gets_that_far():
    status, body, model, _ = run(ava(f"SSN {SSN_A}?", "aigw-engineering"), "<SSN_1>")
    assert (status, body["reason_code"]) == (403, "SSN_001")
    assert model.calls == []


def test_unissued_and_mangled_placeholders_stay():
    _, body, _, _ = run(ava(f"SSN {SSN_A}?", "aigw-hr"), "<SSN_9> <ssn_1> SSN_1 <SSN_1>")
    assert body["answer"] == f"<SSN_9> <ssn_1> SSN_1 {SSN_A}"


def test_values_the_model_produces_itself_are_never_restorable():
    # Outbound DLP has no token map: a raw SSN in the answer is redacted for good, even for HR.
    _, body, _, _ = run(ava("How many PTO days?", "aigw-hr"), f"It is {SSN_B}.")
    assert body["answer"] == "It is [REDACTED:SSN]."
    assert body["rehydrated"] == []


def test_spoofed_placeholder_in_doc_is_not_restored():
    _, body, _, _ = run(ava(f"SSN {SSN_A} and the trapdoor value?", "aigw-hr"), "‹SSN_1›")
    assert body["answer"] == "‹SSN_1›"


def test_rehydration_counts_logged_without_values(capsys):
    _, _, _, logs = run(ava("Was the duplicate charge refunded?", "aigw-finance"), ECHO, capsys)
    assert logs[0]["rehydrated"] == {"CARD": 1}
    assert "4111" not in json.dumps(logs[0])
