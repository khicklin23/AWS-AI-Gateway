"""Verify the AWS Verified Access identity header (PROJECT_SPEC.md 12.4, option B).

Verified Access sends a signed JWT (ES384) in `x-amzn-ava-user-context`. The Lambda has
no internet access, so the public keys are pinned at deploy time (AVA_PUBLIC_KEYS, a JSON
map of key ID -> PEM). Anything unexpected raises IdentityError; callers fail closed.
"""

import base64
import json
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

HEADER = "x-amzn-ava-user-context"
_P384_COORD = 48  # bytes per r / s in a JWS ES384 signature


_KID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")


class IdentityError(Exception):
    """The identity header is missing, malformed, unsigned, expired or untrusted."""

    def __init__(self, message: str, *, unknown_kid: str | None = None):
        super().__init__(message)
        # Set only for a well-formed but unpinned key ID, so the key refresh can find it.
        self.unknown_kid = unknown_kid


@dataclass(frozen=True)
class Identity:
    user_id: str
    user_name: str
    email: str | None
    email_verified: bool
    groups: tuple[str, ...]


def _b64url(segment: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (ValueError, TypeError) as exc:
        raise IdentityError("bad base64url") from exc


def _json(segment: str) -> dict:
    try:
        data = json.loads(_b64url(segment))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise IdentityError("bad JSON") from exc
    if not isinstance(data, dict):
        raise IdentityError("JWT segment is not an object")
    return data


def load_public_keys(raw: str | None) -> dict[str, ec.EllipticCurvePublicKey]:
    """Parse AVA_PUBLIC_KEYS. Empty or missing -> {} (the ALB entry then refuses everyone)."""
    if not raw or not raw.strip():
        return {}
    try:
        pems = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise IdentityError("AVA_PUBLIC_KEYS is not JSON") from exc
    keys = {}
    for kid, pem in pems.items():
        try:
            key = serialization.load_pem_public_key(pem.encode())
        except (ValueError, TypeError, AttributeError) as exc:
            raise IdentityError(f"key {kid} is not a valid PEM public key") from exc
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp384r1":
            raise IdentityError(f"key {kid} is not a P-384 public key")
        keys[kid] = key
    return keys


def _groups(payload: dict) -> tuple[str, ...]:
    """Accept {"<id>": {"group_name": ...}}, ["name", ...] or [{"group_name": ...}, ...]."""
    raw = payload.get("groups") or payload.get("user", {}).get("groups") or {}
    names: set[str] = set()
    if isinstance(raw, dict):
        for gid, info in raw.items():
            name = info.get("group_name") if isinstance(info, dict) else None
            names.add(str(name or gid))
    elif isinstance(raw, list):
        for item in raw:
            name = item.get("group_name") or item.get("id") if isinstance(item, dict) else item
            if name:
                names.add(str(name))
    return tuple(sorted(names))


def verify(
    token: str | None,
    keys: dict[str, ec.EllipticCurvePublicKey],
    *,
    expected_signer: str | None,
    now: float,
) -> Identity:
    if not token:
        raise IdentityError("missing identity header")
    parts = token.split(".")
    if len(parts) != 3:
        raise IdentityError("not a JWS compact token")

    header = _json(parts[0])
    if header.get("alg") != "ES384":
        raise IdentityError("unexpected alg")
    kid = header.get("kid")
    key = keys.get(kid)  # with no pinned keys this is always None: fail closed, but report the kid
    if key is None:
        safe = kid if isinstance(kid, str) and _KID_RE.match(kid) else None
        raise IdentityError("unknown key ID (refresh pinned keys)", unknown_kid=safe)
    if expected_signer and header.get("signer") != expected_signer:
        raise IdentityError("token not signed by our Verified Access instance")

    sig = _b64url(parts[2])
    if len(sig) != 2 * _P384_COORD:
        raise IdentityError("bad signature length")
    der = encode_dss_signature(
        int.from_bytes(sig[:_P384_COORD], "big"), int.from_bytes(sig[_P384_COORD:], "big")
    )
    try:
        key.verify(der, f"{parts[0]}.{parts[1]}".encode(), ec.ECDSA(hashes.SHA384()))
    except InvalidSignature as exc:
        raise IdentityError("bad signature") from exc

    payload = _json(parts[1])
    exp = header.get("exp", payload.get("exp"))
    if not isinstance(exp, int | float) or now >= exp:
        raise IdentityError("token expired or has no exp")

    user = payload.get("user") if isinstance(payload.get("user"), dict) else payload
    user_id = user.get("user_id") or user.get("sub")
    if not user_id:
        raise IdentityError("token has no user ID")
    email = user.get("email")
    if isinstance(email, dict):
        address, verified = email.get("address"), bool(email.get("verified"))
    else:
        address, verified = email, bool(user.get("email_verified"))
    return Identity(
        user_id=str(user_id),
        user_name=str(user.get("user_name") or user.get("preferred_username") or user_id),
        email=address,
        email_verified=verified,
        groups=_groups(payload),
    )
