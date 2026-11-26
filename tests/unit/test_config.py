import pytest

from gateway.config import ConfigError, from_env

BASE = {
    "STAGE": "dev",
    "MODEL_ID": "us.moonshotai.kimi-k3",
    "DOCS_BUCKET": "b",
    "AWS_REGION": "us-east-2",
}


def test_defaults():
    cfg = from_env(BASE)
    assert cfg.max_tokens == 512
    assert cfg.temperature is None  # unset: let the model use its own default


@pytest.mark.parametrize("value", ["", "  "])
def test_blank_temperature_means_unset(value):
    assert from_env({**BASE, "TEMPERATURE": value}).temperature is None


def test_temperature_parsed_when_set():
    assert from_env({**BASE, "TEMPERATURE": "0.2"}).temperature == 0.2


@pytest.mark.parametrize(
    "env",
    [{"TEMPERATURE": "hot"}, {"TEMPERATURE": "1.5"}, {"MAX_TOKENS": "0"}, {"MAX_TOKENS": "9000"}],
)
def test_bad_numbers_fail_closed(env):
    with pytest.raises(ConfigError):
        from_env({**BASE, **env})
