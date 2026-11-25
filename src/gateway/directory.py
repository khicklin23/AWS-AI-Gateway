"""Group lookup in IAM Identity Center (PROJECT_SPEC.md 12.4).

With the Identity Center trust provider, the signed Verified Access header carries only
the user (no groups). Groups are resolved here from the directory, keyed by the user ID
from the verified header, over the identitystore interface endpoint (no internet).
Only groups listed in AVA_GROUP_IDS count; any lookup failure raises DirectoryError and
the caller fails closed.
"""

import json

from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

CLIENT_CONFIG = BotoConfig(
    connect_timeout=2, read_timeout=3, retries={"max_attempts": 2, "mode": "standard"}
)
CACHE_SECONDS = 60  # membership changes apply within a minute per warm container


class DirectoryError(Exception):
    """Group membership could not be resolved."""


def parse_group_ids(raw: str | None) -> dict[str, str]:
    """AVA_GROUP_IDS: JSON {"<group id>": "<group name>"}. Empty -> no lookups."""
    if not raw or not raw.strip():
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in data.items()
    ):
        raise ValueError("AVA_GROUP_IDS must be a JSON object of id -> name")
    return data


def make_client(region: str):
    import boto3

    return boto3.client("identitystore", region_name=region, config=CLIENT_CONFIG)


class GroupDirectory:
    def __init__(self, client, identity_store_id: str, group_names: dict[str, str]):
        self.client = client
        self.identity_store_id = identity_store_id
        self.group_names = dict(group_names)
        self._cache: dict[str, tuple[float, tuple[str, ...]]] = {}

    def groups_for(self, user_id: str, *, now: float) -> tuple[str, ...]:
        hit = self._cache.get(user_id)
        if hit and hit[0] > now:
            return hit[1]
        group_ids: set[str] = set()
        kwargs = {"IdentityStoreId": self.identity_store_id, "MemberId": {"UserId": user_id}}
        try:
            while True:
                resp = self.client.list_group_memberships_for_member(**kwargs)
                group_ids.update(m["GroupId"] for m in resp.get("GroupMemberships", []))
                if not resp.get("NextToken"):
                    break
                kwargs["NextToken"] = resp["NextToken"]
        except (BotoCoreError, ClientError, KeyError) as exc:
            raise DirectoryError("group lookup failed") from exc
        groups = tuple(sorted(self.group_names[g] for g in group_ids if g in self.group_names))
        self._cache[user_id] = (now + CACHE_SECONDS, groups)
        return groups
