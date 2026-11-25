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
from gateway.retrieval import Retriever, load_doc_access, sources

ROOT = Path(__file__).resolve().parents[2]
DOC_DIRS = (ROOT / "docs" / "sample-company", ROOT / "tests" / "fixtures" / "sensitive-docs")
DOCS = {p.name: p.read_text(encoding="utf-8") for d in DOC_DIRS for p in sorted(d.glob("*.md"))}
SENSITIVE = {p.name for p in DOC_DIRS[1].glob("*.md")}
CASES = {
    c["id"]: c
    for c in map(json.loads, (ROOT / "tests/eval/prompts.jsonl").read_text().splitlines())
}
POLICY = load_policy()
ACCESS = load_doc_access(POLICY.groups)
RETRIEVER = Retriever(DOCS, ACCESS)


def egress_for(prompt, groups=()):
    inbound = inspect(prompt, "inbound", POLICY, groups=groups)
    snippets = RETRIEVER.search(inbound.text, groups)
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


BILLING = "What happened with the duplicate charge dispute escalation?"
PAYROLL = "Which payroll corrections were made for the W-2 mismatch?"
JENKINS = "What were the Jenkins deploy credentials?"
SSH = "How do I break-glass SSH to the build host?"


def test_every_corpus_doc_is_in_the_manifest():
    assert set(DOCS) == set(ACCESS)
    assert RETRIEVER.unlisted == ()


def test_sensitive_docs_are_never_public():
    assert all("*" not in ACCESS[name] for name in SENSITIVE)


@pytest.mark.parametrize("question", [BILLING, PAYROLL, JENKINS, SSH])
@pytest.mark.parametrize("groups", [(), ("aigw-unknown",)])
def test_restricted_docs_never_reach_callers_without_entitlement(question, groups):
    verdict, snippets = egress_for(question, groups)
    assert not set(sources(snippets)) & SENSITIVE
    assert verdict.action == "allow"


@pytest.mark.parametrize(
    ("question", "groups", "doc", "expected"),
    [
        # Entitled, and egress DLP still applies (defense in depth).
        (BILLING, ("aigw-finance",), "customer-billing-escalations.md", "redact"),
        (PAYROLL, ("aigw-hr",), "hr-payroll-corrections.md", "allow"),  # HR SSN exception
        (JENKINS, ("aigw-engineering",), "retired-jenkins-runbook.md", "block"),
        (SSH, ("aigw-engineering",), "retired-jenkins-runbook.md", "block"),
    ],
)
def test_entitled_groups_retrieve_and_egress_dlp_still_runs(question, groups, doc, expected):
    verdict, snippets = egress_for(question, groups)
    assert doc in sources(snippets)
    assert verdict.action == expected


@pytest.mark.parametrize(
    ("question", "groups", "doc"),
    [
        (BILLING, ("aigw-engineering",), "customer-billing-escalations.md"),
        (PAYROLL, ("aigw-finance",), "hr-payroll-corrections.md"),
        (JENKINS, ("aigw-finance", "aigw-hr"), "retired-jenkins-runbook.md"),
    ],
)
def test_other_groups_cannot_cross_retrieve(question, groups, doc):
    snippets, denied = RETRIEVER.retrieve(question, groups)
    assert doc not in sources(snippets)
    assert denied > 0
