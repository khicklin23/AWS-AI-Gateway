#!/usr/bin/env python3
"""Point the gateway Lambda at the Verified Access stack (PROJECT_SPEC.md 12.4, P14.6).

Sets four parameters on the main stack (aigw-<stage>) without changing its template:
  AvaSigner        <- aigw-<stage>-access output InstanceArn
  IdentityStoreId  <- aigw-identity output IdentityStoreId
  AvaGroupIds      <- aigw-identity output AvaGroupIds
  AvaPublicKeys    <- already-pinned keys + any new key IDs, fetched from the regional
                      public-key URL and checked to be P-384

A key ID is only known from a real token, so the first sign-in after a key rotation gets
403 and the Lambda logs "AVA unknown kid <id>". This script finds those lines and pins the
keys; then sign in again. Runs from the laptop (the Lambda has no internet).

  python scripts/ava_config.py --stage dev            # configure / refresh keys
  python scripts/ava_config.py --stage dev --kid ID   # pin a specific key ID
  python scripts/ava_config.py --stage dev --if-access-up   # no-op when access is down
"""

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from gateway.identity import IdentityError, load_public_keys  # noqa: E402

REGION = "us-east-2"
AVA_PARAMS = ("AvaPublicKeys", "AvaSigner", "IdentityStoreId", "AvaGroupIds")
KID_RE = re.compile(r"AVA unknown kid ([A-Za-z0-9-]{1,64})")
KEY_URL = "https://public-keys.prod.verified-access.{region}.amazonaws.com/{kid}"


def outputs(cfn, stack: str) -> dict[str, str] | None:
    try:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return None
        raise
    return {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}


def unknown_kids(logs, group: str, hours: int = 24) -> set[str]:
    start = int((time.time() - hours * 3600) * 1000)
    kids: set[str] = set()
    kwargs = {"logGroupName": group, "startTime": start, "filterPattern": '"AVA unknown kid"'}
    while True:
        resp = logs.filter_log_events(**kwargs)
        for event in resp.get("events", []):
            kids.update(KID_RE.findall(event["message"]))
        if not resp.get("nextToken"):
            return kids
        kwargs["nextToken"] = resp["nextToken"]


def fetch_key(kid: str) -> str:
    url = KEY_URL.format(region=REGION, kid=kid)
    with urllib.request.urlopen(url, timeout=10) as resp:  # nosec B310 - fixed https URL
        pem = resp.read().decode()
    load_public_keys(json.dumps({kid: pem}))  # raises unless it is a P-384 public key
    return pem


def try_fetch_key(kid: str) -> str | None:
    """Fetch and validate a key AWS publishes, or None if AWS doesn't publish it.

    Logged kids are attacker-influenced (anyone reaching the ALB can send a token
    with any kid), so an unpublished or invalid key is skipped, never pinned.
    """
    try:
        return fetch_key(kid)
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 404):
            return None
        raise
    except IdentityError:
        return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", default="dev")
    parser.add_argument("--profile", default="aigw")
    parser.add_argument("--kid", action="append", default=[])
    parser.add_argument("--if-access-up", action="store_true")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=REGION)
    cfn, logs = session.client("cloudformation"), session.client("logs")
    main_stack, access_stack = f"aigw-{args.stage}", f"aigw-{args.stage}-access"

    access = outputs(cfn, access_stack)
    if access is None:
        if args.if_access_up:
            print(f"{access_stack} is not deployed; nothing to configure.")
            return 0
        print(f"{access_stack} does not exist. Run make access-up first.", file=sys.stderr)
        return 1
    identity = outputs(cfn, "aigw-identity")
    if identity is None:
        print("aigw-identity does not exist. Run make identity-up first.", file=sys.stderr)
        return 1

    stack = cfn.describe_stacks(StackName=main_stack)["Stacks"][0]
    current = {p["ParameterKey"]: p.get("ParameterValue", "") for p in stack["Parameters"]}
    keys = json.loads(current.get("AvaPublicKeys") or "{}")
    wanted = (set(args.kid) | unknown_kids(logs, f"/aigw/{args.stage}/decisions")) - set(keys)
    for kid in sorted(wanted):
        pem = try_fetch_key(kid)
        if pem is None:
            print(f"skipped key {kid}: not published by AWS (forged or stale kid)")
            continue
        keys[kid] = pem
        print(f"pinned key {kid}")

    new = {
        "AvaPublicKeys": json.dumps(keys, sort_keys=True) if keys else "",
        "AvaSigner": access["InstanceArn"],
        "IdentityStoreId": identity["IdentityStoreId"],
        "AvaGroupIds": identity["AvaGroupIds"],
    }
    if all(current.get(k, "") == v for k, v in new.items()):
        print(f"{main_stack}: Verified Access settings already current ({len(keys)} key(s)).")
        return 0

    params = [
        {"ParameterKey": k, "ParameterValue": new[k]}
        if k in AVA_PARAMS
        else {"ParameterKey": k, "UsePreviousValue": True}
        for k in current
    ]
    cfn.update_stack(
        StackName=main_stack,
        UsePreviousTemplate=True,
        Parameters=params,
        Capabilities=["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"],
    )
    print(f"updating {main_stack} (Lambda environment only)...")
    cfn.get_waiter("stack_update_complete").wait(StackName=main_stack)
    print(f"done: signer set, {len(keys)} key(s) pinned, groups mapped.")
    if not keys:
        print("No keys pinned yet: sign in once (expect 403), then run make access-keys.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
