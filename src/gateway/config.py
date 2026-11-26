"""Environment variable parsing (PROJECT_SPEC.md section 6.2)."""

import os
from collections.abc import Mapping
from dataclasses import dataclass


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    stage: str
    model_id: str
    docs_bucket: str
    docs_prefix: str
    region: str
    log_level: str
    max_tokens: int
    temperature: float | None  # None: omit it (some models reject the field)
    ava_public_keys: str = ""  # JSON {kid: PEM}, pinned at deploy time (12.4)
    ava_signer: str = ""  # expected Verified Access instance ARN
    identity_store_id: str = ""  # Identity Center directory for group lookups (12.4)
    ava_group_ids: str = ""  # JSON {group id: group name}


def from_env(env: Mapping[str, str] = os.environ) -> Config:
    def required(name: str) -> str:
        value = env.get(name, "").strip()
        if not value:
            raise ConfigError(f"missing env var {name}")
        return value

    stage = required("STAGE")
    if stage not in ("dev", "prod"):
        raise ConfigError("STAGE must be dev or prod")
    try:
        max_tokens = int(env.get("MAX_TOKENS", "512"))
        raw_temp = env.get("TEMPERATURE", "").strip()
        temperature = float(raw_temp) if raw_temp else None
    except ValueError as exc:
        raise ConfigError("MAX_TOKENS / TEMPERATURE must be numbers") from exc
    if not 1 <= max_tokens <= 4096 or (temperature is not None and not 0.0 <= temperature <= 1.0):
        raise ConfigError("MAX_TOKENS or TEMPERATURE out of range")

    return Config(
        stage=stage,
        model_id=required("MODEL_ID"),
        docs_bucket=required("DOCS_BUCKET"),
        docs_prefix=env.get("DOCS_PREFIX", "docs/"),
        region=required("AWS_REGION"),
        log_level=env.get("LOG_LEVEL", "INFO"),
        max_tokens=max_tokens,
        temperature=temperature,
        ava_public_keys=env.get("AVA_PUBLIC_KEYS", ""),
        ava_signer=env.get("AVA_SIGNER", ""),
        identity_store_id=env.get("IDENTITY_STORE_ID", ""),
        ava_group_ids=env.get("AVA_GROUP_IDS", ""),
    )
