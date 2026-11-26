#!/usr/bin/env python3
"""CloudWatch Logs -> Splunk HEC poller (PROJECT_SPEC.md section 6.7, Option B).

Reads decision records from /aigw/<stage>/decisions and Verified Access access logs
(OCSF) from /aigw/<stage>/verified-access with the local AWS SSO profile, and posts
them to Splunk HEC on 127.0.0.1:8088. Emails in access logs are replaced by SHA-256
hashes (lower-cased, as in the decision log)
before they leave this machine's memory. A checkpoint file per log group
means restarts don't duplicate events.

  python scripts/splunk_forwarder.py                 # dev, every 30 s
  python scripts/splunk_forwarder.py --stage dev --stage prod --once
"""

import argparse
import hashlib
import json
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKPOINT = ROOT / "splunk" / ".forwarder-checkpoint.json"
HEC_URL = "https://127.0.0.1:8088/services/collector/event"
DECISION_FILTER = '"aigw.decision.v1"'


def log_groups(stage: str) -> list[tuple[str, str | None]]:
    """(log group, CloudWatch filter pattern) pairs forwarded for a stage."""
    return [(f"/aigw/{stage}/decisions", DECISION_FILTER), (f"/aigw/{stage}/verified-access", None)]


def _sha(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()


def _hash_emails(record: dict) -> dict:
    """Replace the two places OCSF access logs carry a raw email with its hash."""
    user = ((record.get("actor") or {}).get("user")) or {}
    if isinstance(user.get("email_addr"), str):
        user["email_sha256"] = _sha(user.pop("email_addr"))
    idc_user = (((record.get("data") or {}).get("context") or {}).get("idc") or {}).get(
        "user"
    ) or {}
    email = idc_user.get("email")
    if isinstance(email, dict) and isinstance(email.get("address"), str):
        email["address_sha256"] = _sha(email.pop("address"))
    return record


# Local Splunk HEC uses a self-signed certificate; only ever talk to 127.0.0.1.
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


def hec_token() -> str:
    env = ROOT / "splunk" / ".env"
    for line in env.read_text(encoding="utf-8").splitlines() if env.exists() else []:
        if line.startswith("SPLUNK_HEC_TOKEN=") and line.split("=", 1)[1].strip():
            return line.split("=", 1)[1].strip()
    sys.exit("SPLUNK_HEC_TOKEN missing: run scripts/splunk_setup.py first")


def load_checkpoint() -> dict:
    try:
        return json.loads(CHECKPOINT.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_checkpoint(cp: dict) -> None:
    tmp = CHECKPOINT.with_suffix(".tmp")
    tmp.write_text(json.dumps(cp, indent=2), encoding="utf-8")
    tmp.replace(CHECKPOINT)


def fetch(logs, group: str, start_ms: int, pattern: str | None = DECISION_FILTER) -> list[dict]:
    events, token = [], None
    while True:
        kwargs = {"logGroupName": group, "startTime": start_ms}
        if pattern:
            kwargs["filterPattern"] = pattern
        if token:
            kwargs["nextToken"] = token
        try:
            resp = logs.filter_log_events(**kwargs)
        except logs.exceptions.ResourceNotFoundException:
            return []
        events += resp.get("events", [])
        token = resp.get("nextToken")
        if not token:
            return sorted(events, key=lambda e: (e["timestamp"], e["eventId"]))


def to_hec(event: dict, group: str) -> dict | None:
    msg = event["message"].strip()
    start = msg.find("{")
    if start < 0:
        return None
    try:
        record = json.loads(msg[start:])
    except json.JSONDecodeError:
        return None
    if group.endswith("/verified-access"):
        try:
            ts = int(record["time"]) / 1000
        except (KeyError, TypeError, ValueError):
            ts = event["timestamp"] / 1000
        return {
            "time": ts,
            "host": f"aigw-{group.split('/')[2]}",
            "source": group,
            "sourcetype": "aigw:ava",
            "index": "aigw",
            "event": _hash_emails(record),
        }
    try:
        ts = datetime.fromisoformat(record["ts"]).timestamp()
    except (KeyError, TypeError, ValueError):
        ts = event["timestamp"] / 1000
    return {
        "time": ts,
        "host": f"aigw-{record.get('stage') or 'unknown'}",
        "source": group,
        "sourcetype": "aigw:decision",
        "index": "aigw",
        "event": record,
    }


def post(token: str, payloads: list[dict]) -> None:
    body = "\n".join(json.dumps(p, separators=(",", ":")) for p in payloads).encode()
    req = urllib.request.Request(  # noqa: S310
        HEC_URL, data=body, method="POST", headers={"Authorization": f"Splunk {token}"}
    )
    with urllib.request.urlopen(req, context=_CTX, timeout=30) as resp:  # noqa: S310  # nosec B310
        if resp.status != 200:
            raise RuntimeError(f"HEC returned {resp.status}")


def run_once(logs, token: str, stages: list[str], since_hours: float) -> int:
    cp = load_checkpoint()
    sent = 0
    for group, pattern in (g for stage in stages for g in log_groups(stage)):
        state = cp.get(
            group, {"last_ts": int((time.time() - since_hours * 3600) * 1000), "seen": []}
        )
        seen = set(state["seen"])
        new = [
            e
            for e in fetch(logs, group, state["last_ts"], pattern)
            if not (e["timestamp"] == state["last_ts"] and e["eventId"] in seen)
        ]
        payloads = [p for p in (to_hec(e, group) for e in new) if p]
        if payloads:
            post(token, payloads)
            sent += len(payloads)
        if new:
            last = new[-1]["timestamp"]
            ids = [e["eventId"] for e in new if e["timestamp"] == last]
            if last == state["last_ts"]:
                ids = list(seen | set(ids))
            cp[group] = {"last_ts": last, "seen": ids}
            save_checkpoint(cp)
    return sent


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", action="append", choices=["dev", "prod"])
    parser.add_argument("--profile", default="aigw")
    parser.add_argument("--region", default="us-east-2")
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--since-hours", type=float, default=24, help="first-run lookback")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    import boto3

    logs = boto3.Session(profile_name=args.profile, region_name=args.region).client("logs")
    token = hec_token()
    stages = args.stage or ["dev"]
    while True:
        try:
            n = run_once(logs, token, stages, args.since_hours)
            print(f"{datetime.now().strftime('%H:%M:%S')} forwarded {n} event(s)", flush=True)
        except (urllib.error.URLError, RuntimeError) as exc:
            print(f"forward failed, will retry: {exc}", file=sys.stderr, flush=True)
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
