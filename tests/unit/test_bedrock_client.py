import pytest
from botocore.exceptions import ClientError, EndpointConnectionError, ReadTimeoutError

from gateway.bedrock_client import CLIENT_CONFIG, BedrockClient, UpstreamError

MODEL = "qwen.qwen3-next-80b-a3b"


class StubRuntime:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def converse(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.response


def ok_response(text="Fifteen days.", inp=410, out=12):
    return {
        "output": {"message": {"role": "assistant", "content": [{"text": text}]}},
        "usage": {"inputTokens": inp, "outputTokens": out, "totalTokens": inp + out},
        "stopReason": "end_turn",
    }


def client(stub):
    return BedrockClient(stub, MODEL, max_tokens=512, temperature=0.2)


def test_success_returns_text_and_usage():
    stub = StubRuntime(ok_response())
    result = client(stub).converse("sys", "user")
    assert (result.text, result.input_tokens, result.output_tokens) == ("Fifteen days.", 410, 12)


def test_request_shape():
    stub = StubRuntime(ok_response())
    client(stub).converse("SYSTEM", "USER")
    call = stub.calls[0]
    assert call["modelId"] == MODEL
    assert call["system"] == [{"text": "SYSTEM"}]
    assert call["messages"] == [{"role": "user", "content": [{"text": "USER"}]}]
    assert call["inferenceConfig"] == {"maxTokens": 512, "temperature": 0.2}


def test_temperature_omitted_when_unset():
    # Some models (e.g. Kimi K3) reject the temperature field outright.
    stub = StubRuntime(ok_response())
    BedrockClient(stub, MODEL, max_tokens=2048, temperature=None).converse("s", "u")
    assert stub.calls[0]["inferenceConfig"] == {"maxTokens": 2048}


def test_reasoning_blocks_ignored():
    resp = ok_response()
    resp["output"]["message"]["content"] = [
        {"reasoningContent": {"reasoningText": {"text": "thinking..."}}},
        {"text": "Answer."},
    ]
    assert client(StubRuntime(resp)).converse("s", "u").text == "Answer."


def test_client_error_maps_to_upstream_with_code_only():
    err = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "secret detail"}}, "Converse"
    )
    with pytest.raises(UpstreamError) as info:
        client(StubRuntime(error=err)).converse("s", "u")
    assert str(info.value) == "AccessDeniedException"  # the code, never the message


@pytest.mark.parametrize("code", ["", "Bad Code; with spaces", "X" * 65, None])
def test_unexpected_error_code_falls_back_to_class_name(code):
    err = ClientError({"Error": {"Code": code, "Message": "m"}}, "Converse")
    with pytest.raises(UpstreamError) as info:
        client(StubRuntime(error=err)).converse("s", "u")
    assert str(info.value) == "ClientError"


def test_timeout_reports_class_name():
    with pytest.raises(UpstreamError) as info:
        client(StubRuntime(error=ReadTimeoutError(endpoint_url="x"))).converse("s", "u")
    assert str(info.value) == "ReadTimeoutError"


def test_read_timeout_maps_to_upstream():
    with pytest.raises(UpstreamError):
        client(StubRuntime(error=ReadTimeoutError(endpoint_url="x"))).converse("s", "u")


def test_endpoint_connection_error_maps_to_upstream():
    with pytest.raises(UpstreamError):
        client(StubRuntime(error=EndpointConnectionError(endpoint_url="x"))).converse("s", "u")


@pytest.mark.parametrize("resp", [{}, {"output": {}}, ok_response(text="   ")])
def test_malformed_or_empty_maps_to_upstream(resp):
    with pytest.raises(UpstreamError):
        client(StubRuntime(resp)).converse("s", "u")


def test_client_config_matches_spec():
    assert CLIENT_CONFIG.connect_timeout == 3
    assert CLIENT_CONFIG.read_timeout == 20
    assert CLIENT_CONFIG.retries == {"max_attempts": 2, "mode": "standard"}
