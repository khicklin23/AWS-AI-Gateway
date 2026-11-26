"""Lambda entry point: orchestration only (PROJECT_SPEC.md sections 2.1, 4 and 12).

Two front doors, one pipeline:
- API Gateway (API key) -> POST /v1/chat, for machine clients (entry "apikey").
- Internal ALB behind AWS Verified Access (entry "ava"): GET / (chat UI), GET /api/me,
  POST /api/chat. Every ALB request needs a valid signed identity; groups drive DLP.

a. normalize + b. inbound DLP -> c. retrieval -> d. egress DLP -> e. Bedrock
-> f. outbound DLP -> g. exactly one decision log line per chat request.
Any exception fails closed.
"""

import base64
import json
import logging
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from http import HTTPStatus
from pathlib import Path

from gateway import decision_log, directory, identity
from gateway.bedrock_client import BedrockClient, UpstreamError, make_runtime_client
from gateway.config import Config, from_env
from gateway.dlp.engine import Verdict, inspect
from gateway.dlp.normalize import normalize
from gateway.dlp.policy import load_policy
from gateway.dlp.tokens import TokenMap, neutralize, rehydrate
from gateway.prompts import canary_for, system_prompt, user_message
from gateway.retrieval import Retriever, load_doc_access, load_docs_from_s3, sources

# Loaded at cold start: a bad policy file stops the function from starting (fail closed).
POLICY = load_policy()
DOC_ACCESS = load_doc_access(POLICY.groups)
USER_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
UI_FILE = Path(__file__).resolve().parent / "static" / "index.html"
HTML_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; "
        "form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


@dataclass(frozen=True)
class State:
    config: Config
    retriever: Retriever
    model: BedrockClient
    system_prompt: str
    canary: str
    ava_keys: dict = field(default_factory=dict)
    ava_signer: str = ""
    groups_dir: directory.GroupDirectory | None = None


class BadRequest(Exception):
    pass


def build_state(config: Config, s3_client, model: BedrockClient, groups_dir=None) -> State:
    docs = load_docs_from_s3(s3_client, config.docs_bucket, config.docs_prefix)
    retriever = Retriever(docs, DOC_ACCESS)
    if retriever.unlisted:
        # Names only. These docs are retrievable by no one until added to doc_access.json.
        logging.getLogger(__name__).warning("docs missing from doc_access: %s", retriever.unlisted)
    sp = system_prompt(config.stage)
    # The system prompt is constant, so its share of the egress scan is done once here.
    if inspect(sp, "egress", POLICY).action != "allow":
        raise RuntimeError("system prompt fails egress DLP")
    return State(
        config,
        retriever,
        model,
        sp,
        canary_for(config.stage),
        identity.load_public_keys(config.ava_public_keys),
        config.ava_signer,
        groups_dir,
    )


_STATE: State | None = None


def _get_state() -> State:
    global _STATE
    if _STATE is None:
        import boto3

        cfg = from_env()
        model = BedrockClient(
            make_runtime_client(cfg.region), cfg.model_id, cfg.max_tokens, cfg.temperature
        )
        group_ids = directory.parse_group_ids(cfg.ava_group_ids)
        groups_dir = None
        if cfg.identity_store_id and group_ids:
            groups_dir = directory.GroupDirectory(
                directory.make_client(cfg.region), cfg.identity_store_id, group_ids
            )
        _STATE = build_state(cfg, boto3.client("s3", region_name=cfg.region), model, groups_dir)
    return _STATE


def lambda_handler(event, context):
    return handle(event, context, _get_state)


def _parse(event: dict) -> tuple[str, str | None]:
    body = event.get("body")
    if body is None:
        raise BadRequest("missing body")
    if event.get("isBase64Encoded"):
        try:
            body = base64.b64decode(body).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise BadRequest("body is not valid base64 UTF-8") from exc
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, TypeError) as exc:
        raise BadRequest("body is not valid JSON") from exc
    if not isinstance(data, dict):
        raise BadRequest("body must be a JSON object")
    prompt = data.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        raise BadRequest("prompt must be a non-empty string")
    user = data.get("user")
    if user is not None and (not isinstance(user, str) or not USER_RE.match(user)):
        raise BadRequest("user must match [a-zA-Z0-9_-]{1,64}")
    return prompt, user


def _redactions(groups, *verdicts: tuple[str, Verdict]) -> list[dict]:
    counts: dict[str, int] = {}
    for direction, v in verdicts:
        if v.action != "redact":
            continue
        redact_rules = {
            r.id for r in POLICY.effective_rules(direction, groups) if r.action == "redact"
        }
        for m in v.matches:
            if m.rule_id in redact_rules:
                counts[m.type] = counts.get(m.type, 0) + m.count
    return [{"type": t, "count": c} for t, c in sorted(counts.items())]


class _Timer:
    def __init__(self, totals: dict, key: str):
        self.totals, self.key = totals, key

    def __enter__(self):
        self.start = time.perf_counter()

    def __exit__(self, *exc):
        self.totals[self.key] += (time.perf_counter() - self.start) * 1000


def _blocked(log: dict, status: int, stage: str | None, reason: str) -> tuple[int, dict]:
    log.update(final_verdict="blocked", reason_code=reason)
    body = {"verdict": "blocked", "reason_code": reason}
    if stage:
        body = {"verdict": "blocked", "stage": stage, "reason_code": reason}
    return status, body


def _header(event: dict, name: str) -> str | None:
    for key, value in (event.get("headers") or {}).items():
        if key.lower() == name:
            return value
    return None


def _verify_identity(event: dict, state: State) -> identity.Identity:
    """Verify the signed header, then resolve groups from the directory if it has none."""
    try:
        ident = identity.verify(
            _header(event, identity.HEADER),
            state.ava_keys,
            expected_signer=state.ava_signer or None,
            now=time.time(),
        )
    except identity.IdentityError as exc:
        if exc.unknown_kid:
            # Key IDs are public. `make access-keys` reads this line to pin the new key.
            logging.getLogger(__name__).warning("AVA unknown kid %s", exc.unknown_kid)
        raise
    if not ident.groups and state.groups_dir is not None:
        ident = replace(ident, groups=state.groups_dir.groups_for(ident.user_id, now=time.time()))
    return ident


def _process(event: dict, get_state: Callable[[], State], log: dict, ms: dict, entry: str):
    ident = None
    if entry == "ava":
        try:
            ident = _verify_identity(event, get_state())
        except identity.IdentityError:
            return _blocked(log, 403, None, "IDENTITY_001")
        except directory.DirectoryError:
            # Groups can tighten policy, so guessing "no groups" would not be fail closed.
            return _blocked(log, 502, None, "IDENTITY_002")
        log.update(identity=decision_log.identity_summary(ident), user=ident.user_name)
    groups = ident.groups if ident else ()

    try:
        prompt, user = _parse(event)
    except BadRequest as exc:
        log.update(final_verdict="blocked", reason_code="BAD_REQUEST")
        return 400, {"error": "bad_request", "detail": str(exc)}
    if ident is None:
        log["user"] = user
    log["prompt_chars"] = len(prompt)

    if len(prompt) > POLICY.max_prompt_chars:
        # Checked before normalizing so oversized bodies cost nothing; hash the raw text.
        log.update(
            prompt_sha256=decision_log.sha256_hex(prompt),
            inbound={"action": "block", "rules": ["SIZE_001"], "counts": {"SIZE_001": 1}},
        )
        return _blocked(log, 413, None, "SIZE_001")

    state = get_state()
    log.update(stage=state.config.stage, model_id=state.config.model_id)

    with _Timer(ms, "dlp"):
        log["prompt_sha256"] = decision_log.sha256_hex(normalize(prompt).text)
        # One placeholder map per request, shared by inbound and egress (PROJECT_SPEC.md 13.3).
        # Placeholder-shaped text from users and docs is defanged first so it can't be restored.
        inbound = inspect(neutralize(prompt), "inbound", POLICY, groups=groups, tokens=TokenMap())
    log["inbound"] = decision_log.stage_summary(inbound)
    if inbound.action == "block":
        return _blocked(log, 403, "inbound", inbound.reason_code)

    with _Timer(ms, "retrieval"):
        snippets, denied_hits = state.retriever.retrieve(inbound.text, groups)
        snippets = [(doc, neutralize(text)) for doc, text in snippets]
    # A count only, never doc names, and never in the response (PROJECT_SPEC.md 13.2).
    log.update(sources=sources(snippets), denied_hits=denied_hits)

    with _Timer(ms, "dlp"):
        egress = inspect(
            user_message(inbound.text, snippets),
            "egress",
            POLICY,
            groups=groups,
            tokens=inbound.tokens,
        )
    log["egress"] = decision_log.stage_summary(egress)
    if egress.action == "block":
        return _blocked(log, 403, "egress", egress.reason_code)

    try:
        with _Timer(ms, "model"):
            result = state.model.converse(state.system_prompt, egress.text)
    except UpstreamError as exc:
        log["upstream_error"] = str(exc)  # code or class name only (see UpstreamError)
        return _blocked(log, 502, None, "UPSTREAM_001")
    log.update(input_tokens=result.input_tokens, output_tokens=result.output_tokens)

    with _Timer(ms, "dlp"):
        # No token map: anything sensitive the model produces itself is redacted for good.
        outbound = inspect(result.text, "outbound", POLICY, canary=state.canary, groups=groups)
    log["outbound"] = decision_log.stage_summary(outbound)
    if outbound.action == "block":
        return _blocked(log, 403, "outbound", outbound.reason_code)

    # Restore placeholders only after outbound DLP, only those issued in this request, and
    # only labels the caller's groups may see. Values go to the response, never the log.
    answer, restored = rehydrate(outbound.text, egress.tokens, POLICY.rehydrate_labels(groups))
    log["rehydrated"] = restored

    verdicts = (("inbound", inbound), ("egress", egress), ("outbound", outbound))
    verdict = "redacted" if any(v.action == "redact" for _, v in verdicts) else "allow"
    log.update(final_verdict=verdict, reason_code=None)
    body = {
        "verdict": verdict,
        "answer": answer,
        "redactions": _redactions(groups, *verdicts),
        "rehydrated": [{"type": t, "count": c} for t, c in restored.items()],
        "sources": log["sources"],
    }
    if inbound.action == "redact":
        # Lets the UI show "what the model saw". Never written to the decision log.
        body["prompt_after_dlp"] = inbound.text
    return 200, body


def _response(status: int, body, *, alb: bool, headers: dict | None = None) -> dict:
    resp = {
        "statusCode": status,
        "headers": headers or {"Content-Type": "application/json"},
        "body": body if isinstance(body, str) else json.dumps(body),
    }
    if alb:
        resp["statusDescription"] = f"{status} {HTTPStatus(status).phrase}"
        resp["isBase64Encoded"] = False
    return resp


def _alb_page(event: dict, get_state: Callable[[], State], request_id: str) -> dict:
    """Non-chat ALB routes. Identity is still required; no decision log (no DLP decision)."""
    method, path = event.get("httpMethod"), event.get("path")
    try:
        ident = _verify_identity(event, get_state())
    except identity.IdentityError:
        if path == "/":
            return _response(403, "<h1>403: identity required</h1>", alb=True, headers=HTML_HEADERS)
        return _response(403, {"request_id": request_id, "error": "identity_required"}, alb=True)
    except directory.DirectoryError:
        return _response(
            502, {"request_id": request_id, "error": "directory_unavailable"}, alb=True
        )
    except Exception:  # noqa: BLE001 - fail closed
        return _response(500, {"request_id": request_id, "error": "internal"}, alb=True)
    if method == "GET" and path in ("/", "/index.html"):
        return _response(200, UI_FILE.read_text(encoding="utf-8"), alb=True, headers=HTML_HEADERS)
    if method == "GET" and path == "/api/me":
        body = {"user_name": ident.user_name, "groups": list(ident.groups)}
        return _response(200, body, alb=True)
    return _response(404, {"request_id": request_id, "error": "not_found"}, alb=True)


def handle(event, context, get_state: Callable[[], State]) -> dict:
    started = time.perf_counter()
    request_id = getattr(context, "aws_request_id", None) or "unknown"
    event = event if isinstance(event, dict) else {}
    alb = "elb" in (event.get("requestContext") or {})
    if alb and not (event.get("httpMethod") == "POST" and event.get("path") == "/api/chat"):
        return _alb_page(event, get_state, request_id)

    caller = (event.get("requestContext") or {}).get("identity") or {}
    log: dict = {
        "request_id": request_id,
        "stage": os.environ.get("STAGE"),
        "entry": "ava" if alb else "apikey",
        "api_key_id": caller.get("apiKeyId"),
        "source_ip": caller.get("sourceIp") or _header(event, "x-forwarded-for"),
    }
    ms = {"dlp": 0.0, "retrieval": 0.0, "model": 0.0}

    try:
        status, body = _process(event, get_state, log, ms, log["entry"])
    except Exception:  # noqa: BLE001 - fail closed on anything unexpected
        status, body = _blocked(log, 500, None, "INTERNAL_001")

    log["http_status"] = status
    log["latency_ms"] = {
        "total": round((time.perf_counter() - started) * 1000),
        **{k: round(v) for k, v in ms.items()},
    }
    decision_log.emit(decision_log.build_record(**log))
    return _response(status, {"request_id": request_id, **body}, alb=alb)
