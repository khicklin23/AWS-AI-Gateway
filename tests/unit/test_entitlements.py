"""Entitlement-aware retrieval (PROJECT_SPEC.md 13.2, P16.1)."""

import json
from types import SimpleNamespace

import pytest

from gateway import handler
from gateway.prompts import canary_for, system_prompt
from gateway.retrieval import AccessError, Retriever, build_doc_access, load_doc_access
from tests.unit.test_handler import CONFIG, StubModel, event
from tests.unit.test_handler_alb import KEYS, alb_event, token_for
from tests.unit.test_identity import SIGNER

GROUPS = ("aigw-engineering", "aigw-finance", "aigw-hr")
DOCS = {
    "pto.md": "# PTO\n\nNew employees get 15 days of paid time off.",
    "payroll.md": "# Payroll\n\nPayroll corrections for the quarterly bonus run.",
    "deploy.md": "# Deploy\n\nDeploy pipeline notes for the bonus feature flag.",
    "stray.md": "# Stray\n\nBonus program draft nobody listed.",
}
ACCESS = build_doc_access(
    {"pto.md": ["*"], "payroll.md": ["aigw-hr"], "deploy.md": ["aigw-engineering"]}, GROUPS
)
R = Retriever(DOCS, ACCESS)


def docs_for(query, groups=()):
    return [d for d, _ in R.search(query, groups)]


def test_public_docs_visible_to_everyone():
    assert docs_for("paid time off") == ["pto.md"]
    assert docs_for("paid time off", ("aigw-hr",)) == ["pto.md"]


def test_restricted_doc_only_for_its_group():
    assert docs_for("payroll corrections") == []
    assert docs_for("payroll corrections", ("aigw-engineering",)) == []
    assert docs_for("payroll corrections", ("aigw-hr",)) == ["payroll.md"]


def test_multiple_groups_see_the_union():
    assert docs_for("bonus", ("aigw-hr", "aigw-engineering")) == ["deploy.md", "payroll.md"]


def test_unlisted_doc_is_retrievable_by_no_one():
    assert R.unlisted == ("stray.md",)
    for groups in [(), GROUPS, ("*",)]:
        assert "stray.md" not in docs_for("bonus program draft", groups)


def test_denied_hits_counts_withheld_paragraphs_only():
    assert R.retrieve("bonus", ())[1] == 2  # payroll + deploy; stray is not indexed at all
    assert R.retrieve("bonus", ("aigw-hr",))[1] == 1
    assert R.retrieve("bonus", GROUPS)[1] == 0


def test_filtering_happens_before_top_k():
    docs = {f"r{i}.md": "alpha beta gamma" for i in range(5)} | {"p.md": "alpha"}
    access = {f"r{i}.md": frozenset({"aigw-hr"}) for i in range(5)} | {"p.md": frozenset("*")}
    snippets, denied = Retriever(docs, access).retrieve("alpha beta gamma")
    assert [d for d, _ in snippets] == ["p.md"]  # restricted top scorers don't crowd it out
    assert denied == 5


@pytest.mark.parametrize(
    ("data", "msg"),
    [
        ([], "JSON object"),
        ({"a.md": []}, "non-empty"),
        ({"a.md": "aigw-hr"}, "non-empty"),
        ({"a.md": ["aigw-sales"]}, "unknown groups"),
        ({"dir/a.md": ["*"]}, "bad document name"),
        ({"a.txt": ["*"]}, "bad document name"),
    ],
)
def test_manifest_validation(data, msg):
    with pytest.raises(AccessError, match=msg):
        build_doc_access(data, GROUPS)


def test_real_manifest_loads(tmp_path):
    assert load_doc_access(GROUPS)
    bad = tmp_path / "x.json"
    bad.write_text("{nope")
    with pytest.raises(AccessError, match="cannot read"):
        load_doc_access(GROUPS, bad)


# Handler wiring --------------------------------------------------------------


def run(evt, capsys):
    model = StubModel()

    def state():
        return handler.State(
            CONFIG, R, model, system_prompt("dev"), canary_for("dev"), KEYS, SIGNER
        )

    resp = handler.handle(evt, SimpleNamespace(aws_request_id="r"), state)
    logs = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.strip()]
    return json.loads(resp["body"]), logs[0], model


def test_apikey_path_gets_public_docs_only(capsys):
    body, log, model = run(event({"prompt": "payroll corrections"}), capsys)
    assert body["sources"] == []
    assert "denied_hits" not in body
    assert log["denied_hits"] == 1
    assert "payroll.md" not in json.dumps(log)
    assert "Payroll corrections" not in model.calls[0][1]


def test_hr_user_retrieves_payroll(capsys):
    evt = alb_event("POST", "/api/chat", {"prompt": "payroll corrections"}, token_for("aigw-hr"))
    body, log, model = run(evt, capsys)
    assert body["sources"] == ["payroll.md"]
    assert log["denied_hits"] == 0
    assert "Payroll corrections" in model.calls[0][1]
