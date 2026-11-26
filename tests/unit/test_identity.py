"""Verified Access identity header verification (PROJECT_SPEC.md P13.3)."""

import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from gateway.identity import IdentityError, load_public_keys, verify

SIGNER = "arn:aws:ec2:us-east-2:531016900956:verified-access-instance/vai-0abc"
NOW = 1_800_000_000
KEY = ec.generate_private_key(ec.SECP384R1())
OTHER = ec.generate_private_key(ec.SECP384R1())


def pem(private_key):
    return (
        private_key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


KEYS = load_public_keys(json.dumps({"kid-1": pem(KEY)}))


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_token(payload=None, *, key=KEY, kid="kid-1", alg="ES384", signer=SIGNER, exp=NOW + 300):
    header = {"alg": alg, "kid": kid, "signer": signer, "exp": exp, "typ": "JWT"}
    payload = payload or {
        "user": {
            "user_id": "u-123",
            "user_name": "KadenAdmin",
            "email": {"address": "kaden@example.com", "verified": True},
        },
        "groups": {
            "g-1": {"group_name": "aigw-finance"},
            "g-2": {"group_name": "aigw-hr"},
        },
    }
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA384())))
    return f"{signing_input}.{b64(r.to_bytes(48, 'big') + s.to_bytes(48, 'big'))}"


def check(token, keys=KEYS, signer=SIGNER, now=NOW):
    return verify(token, keys, expected_signer=signer, now=now)


def test_valid_token():
    ident = check(make_token())
    assert ident.user_id == "u-123"
    assert ident.user_name == "KadenAdmin"
    assert ident.email == "kaden@example.com" and ident.email_verified
    assert ident.groups == ("aigw-finance", "aigw-hr")


@pytest.mark.parametrize(
    "groups",
    [["aigw-hr", "aigw-finance"], [{"group_name": "aigw-hr"}, {"group_name": "aigw-finance"}]],
)
def test_group_shapes(groups):
    token = make_token({"user": {"user_id": "u"}, "groups": groups})
    assert check(token).groups == ("aigw-finance", "aigw-hr")


def test_group_without_name_falls_back_to_id():
    token = make_token({"user": {"user_id": "u"}, "groups": {"9a1b-id": {}}})
    assert check(token).groups == ("9a1b-id",)


@pytest.mark.parametrize(
    ("token_fn", "reason"),
    [
        (lambda: None, "missing"),
        (lambda: "", "missing"),
        (lambda: "a.b", "not a JWS"),
        (lambda: make_token(exp=NOW - 1), "expired"),
        (lambda: make_token(exp=None), "expired"),
        (lambda: make_token(kid="kid-unknown"), "unknown key"),
        (lambda: make_token(key=OTHER), "bad signature"),
        (lambda: make_token(alg="HS256"), "unexpected alg"),
        (lambda: make_token(alg="none"), "unexpected alg"),
        (
            lambda: make_token(
                signer="arn:aws:ec2:us-east-2:999:verified-access-instance/vai-evil"
            ),
            "not signed by our",
        ),
        (lambda: make_token({"user": {"user_name": "no-id"}}), "user ID"),
    ],
)
def test_rejected(token_fn, reason):
    with pytest.raises(IdentityError, match=reason):
        check(token_fn())


def test_tampered_payload_rejected():
    header, _, sig = make_token().split(".")
    forged = b64(json.dumps({"user": {"user_id": "admin"}, "groups": ["aigw-finance"]}).encode())
    with pytest.raises(IdentityError, match="bad signature"):
        check(f"{header}.{forged}.{sig}")


def test_no_keys_configured_rejects_everything():
    with pytest.raises(IdentityError):
        check(make_token(), keys={})


def test_no_keys_still_reports_the_kid_for_bootstrap():
    # The first sign-in happens before any key is pinned; the kid must still be
    # surfaced so `make access-keys` can pin it (it is public, never a secret).
    with pytest.raises(IdentityError) as info:
        check(make_token(kid="2d0b7e1c-aaaa-4bbb-8ccc-0123456789ab"), keys={})
    assert info.value.unknown_kid == "2d0b7e1c-aaaa-4bbb-8ccc-0123456789ab"


def test_no_keys_and_malformed_token_has_no_kid():
    with pytest.raises(IdentityError) as info:
        check("not-a-token", keys={})
    assert info.value.unknown_kid is None


def test_load_public_keys_rejects_wrong_curve():
    p256 = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(IdentityError, match="P-384"):
        load_public_keys(json.dumps({"k": pem(p256)}))


def test_load_public_keys_rejects_malformed_pem():
    with pytest.raises(IdentityError, match="not a valid PEM"):
        load_public_keys(
            json.dumps({"k": "-----BEGIN PUBLIC KEY-----\nxx\n-----END PUBLIC KEY-----\n"})
        )


def test_load_public_keys_empty():
    assert load_public_keys(None) == {}
    assert load_public_keys("  ") == {}
