"""One structured JSON decision line per request (PROJECT_SPEC.md section 6.6).

Metadata only: never the prompt, the response, matched values or API key secrets.
"""

import hashlib
import json
import sys
from datetime import UTC, datetime

SCHEMA = "aigw.decision.v1"
SKIPPED = {"action": "skipped", "rules": [], "counts": {}}

FIELDS = (
    "schema",
    "ts",
    "request_id",
    "stage",
    "entry",
    "identity",
    "api_key_id",
    "user",
    "source_ip",
    "prompt_chars",
    "prompt_sha256",
    "inbound",
    "egress",
    "outbound",
    "final_verdict",
    "reason_code",
    "http_status",
    "model_id",
    "input_tokens",
    "output_tokens",
    "latency_ms",
    "sources",
    "denied_hits",
    "rehydrated",
    "upstream_error",
)


def stage_summary(verdict) -> dict:
    """Reduce a dlp Verdict to rule IDs and counts (no text)."""
    if verdict is None:
        return dict(SKIPPED)
    return {"action": verdict.action, "rules": verdict.rules, "counts": verdict.counts}


def identity_summary(identity) -> dict | None:
    """User ID and groups for the log; the email is hashed, never stored raw."""
    if identity is None:
        return None
    return {
        "user_id": identity.user_id,
        "email_sha256": sha256_hex(identity.email.lower()) if identity.email else None,
        "groups": list(identity.groups),
    }


def sha256_hex(text: str | None) -> str | None:
    return None if text is None else hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_record(**values) -> dict:
    unknown = set(values) - set(FIELDS)
    if unknown:
        raise ValueError(f"unknown decision log fields: {sorted(unknown)}")
    record = {f: None for f in FIELDS}
    record.update(values)
    record["schema"] = SCHEMA
    record["ts"] = record["ts"] or datetime.now(UTC).isoformat(timespec="milliseconds")
    for stage in ("inbound", "egress", "outbound"):
        record[stage] = record[stage] or dict(SKIPPED)
    record["sources"] = record["sources"] or []
    return record


def emit(record: dict, stream=None) -> None:
    stream = stream or sys.stdout
    stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    stream.flush()
