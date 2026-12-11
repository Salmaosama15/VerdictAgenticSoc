from types import SimpleNamespace

import pytest

from verdict.common.llm_client import LLMClient, LLMConfigError, LLMProviderError


def test_parse_plain_json():
    assert LLMClient._parse('{"ok": true}') == {"ok": True}


def test_parse_code_fence_and_think():
    text = '<think>hmm</think>\n```json\n{"ok": true}\n```'
    assert LLMClient._parse(text) == {"ok": True}


def test_parse_rejects_non_object_json():
    with pytest.raises(ValueError, match="JSON object"):
        LLMClient._parse('["not", "an", "object"]')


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


def test_provider_timeout_is_narrowly_wrapped(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")

    class Completions:
        def create(self, **_kwargs):
            raise TimeoutError("password=secret provider detail")

    client_api = SimpleNamespace(chat=SimpleNamespace(completions=Completions()))
    monkeypatch.setattr("verdict.common.llm_client.OpenAI", lambda **_kwargs: client_api)
    client = LLMClient()

    with pytest.raises(LLMProviderError, match="provider request failed"):
        client.chat_json("system", "user")
