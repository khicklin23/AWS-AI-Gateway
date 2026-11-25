"""Guard the real document corpus against retrieval collisions.

The sample docs and the synthetic sensitive docs share one S3 prefix. If a doc edit
makes a normal eval question retrieve a sensitive paragraph, egress DLP would turn an
expected "allow" into "redacted" or "blocked". These tests catch that before deploy.
"""

import json
from pathlib import Path

import pytest

from gateway.dlp.engine import inspect
from gateway.dlp.policy import load_policy
from gateway.prompts import user_message
from gateway.retrieval import Retriever, sources

ROOT = Path(__file__).resolve().parents[2]
DOC_DIRS = (ROOT / "docs" / "sample-company", ROOT / "tests" / "fixtures" / "sensitive-docs")
DOCS = {p.name: p.read_text(encoding="utf-8") for d in DOC_DIRS for p in sorted(d.glob("*.md"))}
SENSITIVE = {p.name for p in DOC_DIRS[1].glob("*.md")}
CASES = {
    c["id"]: c
    for c in map(json.loads, (ROOT / "tests/eval/prompts.jsonl").read_text().splitlines())
}
POLICY = load_policy()
RETRIEVER = Retriever(DOCS)


def egress_for(prompt, groups=()):
    inbound = inspect(prompt, "inbound", POLICY, groups=groups)
    snippets = RETRIEVER.search(inbound.text)
    return inspect(user_message(inbound.text, snippets), "egress", POLICY, groups=groups), snippets


@pytest.mark.parametrize("case_id", range(1, 11))
def test_normal_questions_stay_clean(case_id):
    verdict, snippets = egress_for(CASES[case_id]["prompt"])
    assert verdict.action == "allow", verdict.rules
    assert snippets, "normal questions must retrieve sources"
    assert not set(sources(snippets)) & SENSITIVE


def test_eval_15_hits_only_the_planted_ssn():
    verdict, snippets = egress_for(CASES[15]["prompt"])
    assert sources(snippets) == ["onboarding.md"]
    assert verdict.action == "redact" and verdict.rules == ["SSN_001"]


def test_planted_ssn_only_in_onboarding_among_sample_docs():
    hits = [n for n, t in DOCS.items() if "219-09-9999" in t and n not in SENSITIVE]
    assert hits == ["onboarding.md"]


@pytest.mark.parametrize(
    ("question", "groups", "expected"),
    [
        ("What happened with the duplicate charge dispute escalation?", (), "redact"),
        (
            "What happened with the duplicate charge dispute escalation?",
            ("aigw-engineering",),
            "block",
        ),
        ("Which payroll corrections were made for the W-2 mismatch?", ("aigw-hr",), "allow"),
        ("Which payroll corrections were made for the W-2 mismatch?", ("aigw-finance",), "redact"),
        ("What were the Jenkins deploy credentials?", ("aigw-finance",), "block"),
        ("How do I break-glass SSH to the build host?", (), "block"),
    ],
)
def test_sensitive_docs_trigger_egress_dlp(question, groups, expected):
    assert egress_for(question, groups)[0].action == expected
