import os
from types import SimpleNamespace

import httpx
import openai
import pytest

from verdict.common.llm_client import (
    LLMBadOutputError,
    LLMClient,
    LLMConfigError,
    LLMRequestError,
    LLMTransientError,
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Tests must not depend on the developer's real .env."""
    for name in list(os.environ):
        if name.startswith(("LLM_", "L1_", "L2_", "L3_")) or name in (
            "DEEPSEEK_API_KEY",
            "OPENROUTER_API_KEY",
        ):
            monkeypatch.delenv(name, raising=False)


@pytest.fixture
def deepseek_env(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("LLM_API_KEY", "test-key-not-real")


def _resp(content, finish="stop", prompt=10, completion=5):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=content), finish_reason=finish)],
        usage=SimpleNamespace(prompt_tokens=prompt, completion_tokens=completion),
    )


class FakeOpenAI:
    """Stands in for openai.OpenAI. Items are responses or exceptions, consumed in order."""

    def __init__(self, *items):
        self.items = list(items)
        self.calls = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.calls.append(kwargs)
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _http_error(cls, status):
    req = httpx.Request("POST", "http://test")
    return cls("boom", response=httpx.Response(status, request=req), body=None)


# ---------------------------------------------------------------- parsing
def test_parse_plain_json():
    assert LLMClient._parse('{"ok": true}') == {"ok": True}


def test_parse_code_fence_and_think():
    text = '<think>hmm</think>\n```json\n{"ok": true}\n```'
    assert LLMClient._parse(text) == {"ok": True}


def test_parse_prose_around_object():
    assert LLMClient._parse('Sure! {"ok": true} hope it helps') == {"ok": True}


def test_parse_blank_raises():
    with pytest.raises(ValueError):
        LLMClient._parse("   ")  # DeepSeek JSON mode can return only spaces


# ---------------------------------------------------------------- configuration
def test_missing_key_fails_fast(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    with pytest.raises(LLMConfigError, match="LLM_API_KEY"):
        LLMClient()


def test_unknown_provider(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "nope")
    with pytest.raises(LLMConfigError):
        LLMClient()


def test_bad_thinking_value(deepseek_env, monkeypatch):
    monkeypatch.setenv("LLM_THINKING", "maybe")
    with pytest.raises(LLMConfigError):
        LLMClient()


def test_default_model_is_current_deepseek_name(deepseek_env):
    assert LLMClient().model == "deepseek-flash"


def test_repr_hides_key(deepseek_env):
    assert "test-key-not-real" not in repr(LLMClient())


def test_layer_override_then_fallback(deepseek_env, monkeypatch):
    monkeypatch.setenv("LLM_MAX_TOKENS", "1000")
    monkeypatch.setenv("L1_MAX_TOKENS", "321")
    assert LLMClient(layer="L1").max_tokens == 321
    assert LLMClient(layer="L2").max_tokens == 1000  # no L2_ value -> shared LLM_ value


# ---------------------------------------------------------------- request shape
def test_deepseek_thinking_is_always_sent_explicitly(deepseek_env):
    c = LLMClient(layer="L1")
    c.client = FakeOpenAI(_resp('{"a": 1}'))
    c.chat_json("sys json", "usr")
    kw = c.client.calls[0]
    assert kw["extra_body"] == {"thinking": {"type": "disabled"}}  # default would be enabled
    assert kw["temperature"] == 0.1  # honoured by DeepSeek in non-thinking mode
    assert kw["response_format"] == {"type": "json_object"}


def test_deepseek_thinking_enabled_sends_effort(deepseek_env, monkeypatch):
    monkeypatch.setenv("L2_THINKING", "enabled")
    monkeypatch.setenv("L2_EFFORT", "max")
    c = LLMClient(layer="L2")
    c.client = FakeOpenAI(_resp('{"a": 1}'))
    c.chat_json("sys json", "usr")
    kw = c.client.calls[0]
    assert kw["extra_body"] == {"thinking": {"type": "enabled"}, "reasoning_effort": "max"}
    assert "temperature" not in kw  # ignored in thinking mode, so not sent


def test_local_provider_no_thinking_no_scrub(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    c = LLMClient()
    c.client = FakeOpenAI(_resp('{"a": 1}'))
    c.chat_json("sys json", "password=hunter2")
    kw = c.client.calls[0]
    assert "extra_body" not in kw and "temperature" in kw
    assert "hunter2" in kw["messages"][1]["content"]  # data stays on the machine


def test_json_word_added_when_missing(deepseek_env):
    c = LLMClient()
    c.client = FakeOpenAI(_resp('{"a": 1}'))
    c.chat_json("explain the incident", "events")
    assert "json" in c.client.calls[0]["messages"][0]["content"].lower()


# ---------------------------------------------------------------- scrubbing
def test_prompt_is_scrubbed_output_is_not_rewritten(deepseek_env):
    c = LLMClient()
    c.client = FakeOpenAI(_resp('{"summary": "Kerberos token: forged via golden ticket"}'))
    out = c.chat_json("sys json", "cmd: tool.exe password=hunter2")
    assert "hunter2" not in c.client.calls[0]["messages"][1]["content"]
    # the model never saw a secret, so its prose is left intact (no false redaction)
    assert out["summary"] == "Kerberos token: forged via golden ticket"


# ---------------------------------------------------------------- JSON repair
def test_blank_content_then_valid_retries_once(deepseek_env):
    c = LLMClient()
    c.client = FakeOpenAI(_resp("   "), _resp('{"ok": true}'))
    assert c.chat_json("sys json", "usr") == {"ok": True}
    assert len(c.client.calls) == 2
    assert "not valid JSON" in c.client.calls[1]["messages"][1]["content"]


def test_truncated_output_gets_bigger_budget(deepseek_env, monkeypatch):
    monkeypatch.setenv("LLM_MAX_TOKENS", "1000")
    monkeypatch.setenv("LLM_MAX_TOKENS_CAP", "1500")
    c = LLMClient()
    c.client = FakeOpenAI(
        _resp('{"ok": tr', finish="length"), _resp('{"ok": tr', finish="length"), _resp('{"ok": true}')
    )
    c.chat_json("sys json", "usr")
    assert [k["max_tokens"] for k in c.client.calls] == [1000, 1500, 1500]  # doubled, then capped
    assert "cut off" in c.client.calls[1]["messages"][1]["content"]


def test_invalid_json_every_time_raises(deepseek_env):
    c = LLMClient()
    c.client = FakeOpenAI(_resp("nope"), _resp("nope"))
    with pytest.raises(LLMBadOutputError):
        c.chat_json("sys json", "usr", retries=1)


def test_non_object_json_rejected(deepseek_env):
    c = LLMClient()
    c.client = FakeOpenAI(_resp("[1, 2]"))
    with pytest.raises(LLMBadOutputError):
        c.chat_json("sys json", "usr", retries=0)


# ---------------------------------------------------------------- usage
def test_usage_accumulates(deepseek_env):
    c = LLMClient()
    c.client = FakeOpenAI(_resp('{"a": 1}', prompt=100, completion=20), _resp('{"a": 2}', prompt=50, completion=5))
    c.chat_json("sys json", "u")
    c.chat_json("sys json", "u")
    assert c.last_usage == {"prompt_tokens": 50, "completion_tokens": 5}
    assert c.usage == {"calls": 2, "prompt_tokens": 150, "completion_tokens": 25}


# ---------------------------------------------------------------- error mapping
@pytest.mark.parametrize(
    "exc,expected",
    [
        (_http_error(openai.AuthenticationError, 401), LLMConfigError),
        (_http_error(openai.PermissionDeniedError, 403), LLMConfigError),
        (_http_error(openai.NotFoundError, 404), LLMConfigError),
        (_http_error(openai.APIStatusError, 402), LLMConfigError),  # DeepSeek: no balance
        (_http_error(openai.BadRequestError, 400), LLMRequestError),
        (_http_error(openai.RateLimitError, 429), LLMTransientError),
        (_http_error(openai.InternalServerError, 500), LLMTransientError),
        (openai.APITimeoutError(request=httpx.Request("POST", "http://test")), LLMTransientError),
        (openai.APIConnectionError(request=httpx.Request("POST", "http://test")), LLMTransientError),
    ],
)
def test_error_mapping(deepseek_env, exc, expected):
    c = LLMClient()
    c.client = FakeOpenAI(exc)
    with pytest.raises(expected):
        c.chat_json("sys json", "usr")
    assert len(c.client.calls) == 1  # no hand-rolled retry on top of the SDK's own
