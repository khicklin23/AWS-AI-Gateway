"""Key pinning must not trust key IDs just because they appear in logs.

Anyone who can reach the ALB can make the gateway log an arbitrary (format-valid)
kid. ava_config.py fetches each logged kid from AWS; one AWS doesn't publish must
be skipped, not crash the refresh or get pinned.
"""

import importlib.util
import urllib.error
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "ava_config", Path(__file__).parents[2] / "scripts" / "ava_config.py"
)
ava_config = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ava_config)


def http_error(code):
    def raise_(*_a, **_k):
        raise urllib.error.HTTPError("https://x", code, "nope", {}, None)

    return raise_


@pytest.mark.parametrize("code", [403, 404])
def test_unpublished_kid_is_skipped(monkeypatch, code):
    monkeypatch.setattr(ava_config.urllib.request, "urlopen", http_error(code))
    assert ava_config.try_fetch_key("00000000-0000-0000-0000-000000000000") is None


def test_server_errors_still_raise(monkeypatch):
    monkeypatch.setattr(ava_config.urllib.request, "urlopen", http_error(500))
    with pytest.raises(urllib.error.HTTPError):
        ava_config.try_fetch_key("134f42e2-51fe-44cd-894b-bf7fd8b9bb96")


def test_non_p384_key_is_skipped(monkeypatch):
    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----\n"

    monkeypatch.setattr(ava_config.urllib.request, "urlopen", lambda *a, **k: Resp())
    assert ava_config.try_fetch_key("134f42e2-51fe-44cd-894b-bf7fd8b9bb96") is None
