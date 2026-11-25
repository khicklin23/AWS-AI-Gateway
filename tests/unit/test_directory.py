"""Group lookup from IAM Identity Center (PROJECT_SPEC.md 12.4)."""

import json
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

from gateway import handler
from gateway.directory import CACHE_SECONDS, DirectoryError, GroupDirectory, parse_group_ids
from gateway.prompts import canary_for, system_prompt
from gateway.retrieval import Retriever
from tests.unit.test_handler import CONFIG, StubModel, open_access
from tests.unit.test_handler_alb import KEYS, alb_event
from tests.unit.test_identity import SIGNER, make_token

IDS = {"g-eng": "aigw-engineering", "g-fin": "aigw-finance", "g-hr": "aigw-hr"}
CARD = "Is card 4111 1111 1111 1111 still active?"


class StubIdentityStore:
    def __init__(self, pages=None, error=None):
        self.pages = pages or [{"GroupMemberships": []}]
        self.error, self.calls = error, []

    def list_group_memberships_for_member(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.pages[len(self.calls) - 1]


def memberships(*ids, token=None):
    page = {"GroupMemberships": [{"GroupId": g, "MemberId": {"UserId": "u"}} for g in ids]}
    if token:
        page["NextToken"] = token
    return page


def test_maps_known_ids_to_names_and_ignores_others():
    store = StubIdentityStore([memberships("g-hr", "g-other", "g-fin")])
    d = GroupDirectory(store, "d-123", IDS)
    assert d.groups_for("u-1", now=0) == ("aigw-finance", "aigw-hr")
    assert store.calls[0] == {"IdentityStoreId": "d-123", "MemberId": {"UserId": "u-1"}}


def test_paginates():
    store = StubIdentityStore([memberships("g-hr", token="t1"), memberships("g-eng")])
    assert GroupDirectory(store, "d", IDS).groups_for("u", now=0) == (
        "aigw-engineering",
        "aigw-hr",
    )
    assert store.calls[1]["NextToken"] == "t1"


def test_caches_per_user_until_expiry():
    store = StubIdentityStore([memberships("g-hr"), memberships("g-fin")])
    d = GroupDirectory(store, "d", IDS)
    assert d.groups_for("u", now=100) == ("aigw-hr",)
    assert d.groups_for("u", now=100 + CACHE_SECONDS - 1) == ("aigw-hr",)
    assert len(store.calls) == 1
    assert d.groups_for("u", now=100 + CACHE_SECONDS) == ("aigw-finance",)


def test_errors_raise_directory_error():
    err = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}}, "List")
    with pytest.raises(DirectoryError):
        GroupDirectory(StubIdentityStore(error=err), "d", IDS).groups_for("u", now=0)


def test_parse_group_ids():
    assert parse_group_ids("") == {}
    assert parse_group_ids(json.dumps(IDS)) == IDS
    with pytest.raises(ValueError):
        parse_group_ids('["g-hr"]')


# Handler: Identity Center tokens carry no groups ------------------------------


def idc_token():
    """The real Identity Center payload shape: user only, no groups."""
    return make_token(
        {"user": {"user_id": "u-9", "user_name": "pat", "email": {"address": "p@x.io"}}},
        exp=4_000_000_000,
    )


def run(path, store, body=None, method="POST"):
    model = StubModel()
    d = GroupDirectory(store, "d-123", IDS)

    def state():
        docs = {"pto.md": "# PTO\n\n15 days."}
        return handler.State(
            CONFIG,
            Retriever(docs, open_access(docs)),
            model,
            system_prompt("dev"),
            canary_for("dev"),
            KEYS,
            SIGNER,
            d,
        )

    resp = handler.handle(alb_event(method, path, body, idc_token()), SimpleNamespace(), state)
    return resp["statusCode"], json.loads(resp["body"]), model


def test_groups_from_directory_drive_dlp():
    status, body, model = run(
        "/api/chat", StubIdentityStore([memberships("g-eng")]), {"prompt": CARD}
    )
    assert (status, body["reason_code"]) == (403, "CARD_001")  # engineering blocks cards
    assert model.calls == []


def test_me_shows_directory_groups():
    status, body, _ = run("/api/me", StubIdentityStore([memberships("g-fin")]), method="GET")
    assert body == {"user_name": "pat", "groups": ["aigw-finance"]}


def test_directory_failure_fails_closed():
    err = ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "List")
    status, body, model = run("/api/chat", StubIdentityStore(error=err), {"prompt": "hi"})
    assert (status, body["reason_code"]) == (502, "IDENTITY_002")
    assert model.calls == []
    status, _, _ = run("/api/me", StubIdentityStore(error=err), method="GET")
    assert status == 502


def test_unknown_kid_logged_for_key_refresh(caplog):
    bad = make_token(kid="11111111-2222-3333-4444-555555555555", exp=4_000_000_000)
    model = StubModel()
    docs = {"a.md": "x"}
    st = handler.State(
        CONFIG, Retriever(docs, open_access(docs)), model, "sp", canary_for("dev"), KEYS, SIGNER
    )
    evt = alb_event("POST", "/api/chat", {"prompt": "hi"}, bad)
    resp = handler.handle(evt, SimpleNamespace(), lambda: st)
    assert resp["statusCode"] == 403
    assert "AVA unknown kid 11111111-2222-3333-4444-555555555555" in caplog.text


def test_malformed_kid_not_logged(caplog):
    bad = make_token(kid="evil\nkid injected", exp=4_000_000_000)
    docs = {"a.md": "x"}
    st = handler.State(
        CONFIG, Retriever(docs, open_access(docs)), StubModel(), "sp", "c", KEYS, SIGNER
    )
    handler.handle(
        alb_event("POST", "/api/chat", {"prompt": "hi"}, bad), SimpleNamespace(), lambda: st
    )
    assert "unknown kid" not in caplog.text
