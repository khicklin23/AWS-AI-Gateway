"""Thin wrapper around bedrock-runtime Converse (PROJECT_SPEC.md section 6.4).

Every failure becomes UpstreamError, which the handler maps to 502 UPSTREAM_001.
"""

import re
from dataclasses import dataclass

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

CLIENT_CONFIG = Config(
    connect_timeout=3,
    read_timeout=20,
    retries={"max_attempts": 2, "mode": "standard"},
)


class UpstreamError(Exception):
    """Bedrock failed, timed out or returned something unusable.

    str(error) is a short identifier safe to log: an AWS error code such as
    AccessDeniedException, or an exception class name. Never an error message.
    """


_SAFE_CODE = re.compile(r"[A-Za-z][A-Za-z0-9.]{0,63}")


def _error_id(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code")
        if isinstance(code, str) and _SAFE_CODE.fullmatch(code):
            return code
    return type(exc).__name__


@dataclass(frozen=True)
class ModelResult:
    text: str
    input_tokens: int
    output_tokens: int


def make_runtime_client(region: str):
    import boto3

    return boto3.client("bedrock-runtime", region_name=region, config=CLIENT_CONFIG)


class BedrockClient:
    def __init__(self, client, model_id: str, max_tokens: int, temperature: float | None):
        self._client = client
        self.model_id = model_id
        self.max_tokens = max_tokens
        self.temperature = temperature

    def converse(self, system: str, user_text: str) -> ModelResult:
        inference = {"maxTokens": self.max_tokens}
        if self.temperature is not None:
            inference["temperature"] = self.temperature
        try:
            resp = self._client.converse(
                modelId=self.model_id,
                system=[{"text": system}],
                messages=[{"role": "user", "content": [{"text": user_text}]}],
                inferenceConfig=inference,
            )
        except (ClientError, BotoCoreError) as exc:
            # BotoCoreError covers ReadTimeoutError, ConnectTimeoutError and
            # EndpointConnectionError. Only the error class name leaves this function.
            raise UpstreamError(_error_id(exc)) from exc

        try:
            blocks = resp["output"]["message"]["content"]
            # Keep only plain text blocks; ignore any reasoning blocks a model may add.
            text = "".join(b["text"] for b in blocks if "text" in b).strip()
            usage = resp.get("usage", {})
            result = ModelResult(
                text=text,
                input_tokens=int(usage.get("inputTokens", 0)),
                output_tokens=int(usage.get("outputTokens", 0)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise UpstreamError("MalformedResponse") from exc
        if not result.text:
            raise UpstreamError("EmptyResponse")
        return result
