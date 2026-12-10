import json
from types import SimpleNamespace

import httpx
import openai
import pytest

from verdict.common import llm_client
from verdict.common.llm_client import (
    LLMClient,
    LLMConfigError,
    LLMError,
    LLMOutputError,
    LLMTransientError,
)

ENV_VARS = (
    "LLM_PROVIDER",
    "LLM_MODEL",
    "LLM_MODEL_L1",
    "LLM_BASE_URL",
    "LLM_JSON_MODE",
    "LLM_MAX_TOKENS",
    "LLM_MAX_RETRIES",
    "LLM_TIMEOUT",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
)


class FakeCompletions:
    """Plays back a script: an Exception is raised, anything else is returned."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _resp(content, finish="stop", usage=(10, 5)):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=content), finish_reason=finish)],
        usage=SimpleNamespace(prompt_tokens=usage[0], completion_tokens=usage[1]),
    )


def _status_error(cls, status):
    response = httpx.Response(status, request=httpx.Request("POST", "http://x"))
    return cls("boom", response=response, body=None)


def _conn_error(cls):
    return cls(request=httpx.Request("POST", "http://x"))


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(llm_client.time, "sleep", lambda s: None)  # no real backoff waits


def _client(monkeypatch, script, provider="ollama", **env):
    monkeypatch.setenv("LLM_PROVIDER", provider)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    client = LLMClient(layer="L1")
    fake = FakeCompletions(script)
    client.client = SimpleNamespace(chat=SimpleNamespace(completions=fake))
    return client, fake


def test_parse_plain_json():
    assert LLMClient._parse('{"ok": true}') == {"ok": True}


def test_parse_code_fence_and_think():
    text = '<think>hmm</think>\n```json\n{"ok": true}\n```'
    assert LLMClient._parse(text) == {"ok": True}


@pytest.mark.parametrize("bad", ["", "not json", "[1, 2]", '"text"', '{"confidence": NaN}'])
def test_parse_rejects_non_objects_and_nan(bad):
    with pytest.raises(ValueError):
        LLMClient._parse(bad)


def test_unknown_provider_is_config_error(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "nope")
    with pytest.raises(LLMConfigError):
        LLMClient()


def test_missing_key_is_config_error_and_still_a_runtime_error(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    with pytest.raises(RuntimeError) as exc:
        LLMClient()
    assert isinstance(exc.value, LLMConfigError)


def test_placeholder_model_from_env_example_is_ignored(monkeypatch):
    client, _ = _client(monkeypatch, [], LLM_MODEL="changeme")
    assert client.model == "qwen3:4b"  # the ollama preset


def test_per_layer_model_override(monkeypatch):
    client, _ = _client(monkeypatch, [], LLM_MODEL="base-model", LLM_MODEL_L1="l1-model")
    assert client.model == "l1-model"


def test_invalid_number_env_is_config_error(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("LLM_MAX_TOKENS", "lots")
    with pytest.raises(LLMConfigError):
        LLMClient()


def test_chat_json_ok_and_usage_tracking(monkeypatch):
    client, fake = _client(monkeypatch, [_resp('{"a": 1}', usage=(120, 30)), _resp('{"a": 2}')])
    assert client.chat_json("sys JSON", "user") == {"a": 1}
    assert client.last_usage == {"prompt_tokens": 120, "completion_tokens": 30}
    client.chat_json("sys JSON", "user")
    assert client.total_usage == {"prompt_tokens": 130, "completion_tokens": 35, "calls": 2}
    assert fake.calls[0]["max_tokens"] == 1500
    assert fake.calls[0]["response_format"] == {"type": "json_object"}


def test_transient_error_is_retried(monkeypatch):
    err = _status_error(openai.RateLimitError, 429)
    client, fake = _client(monkeypatch, [err, _conn_error(openai.APITimeoutError), _resp("{}")])
    assert client.chat_json("s", "u") == {}
    assert len(fake.calls) == 3


def test_transient_error_gives_up_after_retries(monkeypatch):
    script = [_conn_error(openai.APIConnectionError)] * 4  # 1 call + 3 retries
    client, fake = _client(monkeypatch, script)
    with pytest.raises(LLMTransientError):
        client.chat_json("s", "u")
    assert len(fake.calls) == 4


@pytest.mark.parametrize(
    "cls,status",
    [
        (openai.AuthenticationError, 401),
        (openai.PermissionDeniedError, 403),
        (openai.NotFoundError, 404),
    ],
)
def test_auth_and_model_errors_are_config_errors_and_not_retried(monkeypatch, cls, status):
    client, fake = _client(monkeypatch, [_status_error(cls, status)])
    with pytest.raises(LLMConfigError):
        client.chat_json("s", "u")
    assert len(fake.calls) == 1


def test_http_402_is_config_error(monkeypatch):
    client, _ = _client(monkeypatch, [_status_error(openai.APIStatusError, 402)])
    with pytest.raises(LLMConfigError):
        client.chat_json("s", "u")


def test_generic_5xx_status_is_transient(monkeypatch):
    client, fake = _client(monkeypatch, [_status_error(openai.APIStatusError, 503), _resp("{}")])
    assert client.chat_json("s", "u") == {}
    assert len(fake.calls) == 2


def test_empty_choices_is_transient(monkeypatch):
    empty = SimpleNamespace(choices=[], usage=None)
    client, _ = _client(monkeypatch, [empty] * 4)
    with pytest.raises(LLMTransientError):
        client.chat_json("s", "u")


def test_invalid_json_is_retried_with_one_nudge_then_succeeds(monkeypatch):
    client, fake = _client(monkeypatch, [_resp("oops"), _resp("still bad"), _resp('{"ok": 1}')])
    assert client.chat_json("s", "base") == {"ok": 1}
    users = [c["messages"][1]["content"] for c in fake.calls]
    assert users[0] == "base"
    assert users[1] == users[2] and users[1].count("not valid JSON") == 1  # nudge not stacked


def test_invalid_json_forever_raises_output_error(monkeypatch):
    client, fake = _client(monkeypatch, [_resp("nope")] * 3)
    with pytest.raises(LLMOutputError):
        client.chat_json("s", "u")
    assert len(fake.calls) == 3


def test_json_mode_rejected_by_provider_falls_back(monkeypatch):
    client, fake = _client(monkeypatch, [_status_error(openai.BadRequestError, 400), _resp("{}")])
    assert client.chat_json("s", "u") == {}
    assert "response_format" in fake.calls[0] and "response_format" not in fake.calls[1]
    assert client.json_mode is False


def test_bad_request_without_json_mode_is_plain_llm_error(monkeypatch):
    client, _ = _client(
        monkeypatch, [_status_error(openai.BadRequestError, 400)], LLM_JSON_MODE="0"
    )
    with pytest.raises(LLMError) as exc:
        client.chat_json("s", "u")
    assert not isinstance(exc.value, LLMConfigError)  # e.g. prompt too long: caller degrades


def test_secrets_are_scrubbed_only_for_external_providers(monkeypatch):
    client, fake = _client(monkeypatch, [_resp("{}")], provider="deepseek")
    client.chat_json("sys", "net use /user:x password=hunter2")
    assert "hunter2" not in json.dumps(fake.calls[0]["messages"])

    client, fake = _client(monkeypatch, [_resp("{}")], provider="ollama")
    client.chat_json("sys", "net use /user:x password=hunter2")
    assert "hunter2" in json.dumps(fake.calls[0]["messages"])


def test_layer_argument_is_compatible(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")
    monkeypatch.setattr("verdict.common.llm_client.OpenAI", lambda **_kwargs: object())

    client = LLMClient(layer="L1")

    assert client.layer == "L1"
    assert client.provider == "deepseek"
    assert client.usage == {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0}


def test_missing_deepseek_key_raises_config_error(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    with pytest.raises(LLMConfigError, match="Missing DEEPSEEK_API_KEY"):
        LLMClient()


def test_unknown_provider_raises_config_error(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "unknown")

    with pytest.raises(LLMConfigError, match="Unknown LLM_PROVIDER"):
        LLMClient()


def test_usage_tracks_api_response(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")

    response = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'))],
        usage={"prompt_tokens": 12, "completion_tokens": 7},
    )

    class Completions:
        def create(self, **_kwargs):
            return response

    client_api = SimpleNamespace(chat=SimpleNamespace(completions=Completions()))
    monkeypatch.setattr("verdict.common.llm_client.OpenAI", lambda **_kwargs: client_api)

    client = LLMClient(layer="L1")
    assert client.chat_json("system", "user") == {"ok": True}
    assert client.usage == {"calls": 1, "prompt_tokens": 12, "completion_tokens": 7}
