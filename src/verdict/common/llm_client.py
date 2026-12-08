"""Provider-agnostic LLM client for every Verdict layer.

Switch provider / model / thinking with env vars only (see .env.example).
Per-layer overrides: LLMClient(layer="L1") reads L1_<NAME> first, then LLM_<NAME>.

Error contract (callers can rely on this):
  LLMConfigError    bad/missing key, unknown provider/model, no balance: 401/402/403/404.
                    Fix config; never retried, never silently degraded.
  LLMTransientError timeout, connection, 429, 5xx. The SDK already retried with backoff.
  LLMRequestError   400/422: this request is invalid (e.g. too long). Not retried.
  LLMBadOutputError empty / truncated / non-JSON output even after the repair re-ask.
All inherit from LLMError (a RuntimeError, so old `except RuntimeError` code keeps working).
"""

from __future__ import annotations

import json
import logging
import os
import re
import time

from dotenv import find_dotenv, load_dotenv
from openai import (
    APIConnectionError,
    APIStatusError,
    AuthenticationError,
    BadRequestError,
    NotFoundError,
    OpenAI,
    PermissionDeniedError,
)

from verdict.common.scrub import scrub

# usecwd=True: search from the working directory (repo root). The default search walks the
# call stack and crashes with AssertionError when Python runs from stdin / a REPL.
load_dotenv(find_dotenv(usecwd=True))
log = logging.getLogger("verdict.llm")

PRESETS = {
    "deepseek": {
        "base_url": "https://api.deepseek.com",
        "model": "deepseek-flash",
        "key_env": "DEEPSEEK_API_KEY",
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "model": "deepseek/deepseek-chat",
        "key_env": "OPENROUTER_API_KEY",
    },
    "ollama": {"base_url": "http://localhost:11434/v1", "model": "qwen3:4b", "key_env": None},
    "vllm": {"base_url": "http://localhost:8000/v1", "model": "Qwen/Qwen3-8B", "key_env": None},
}
LOCAL_PROVIDERS = ("ollama", "vllm")


class LLMError(RuntimeError):
    """Base class for every LLM failure."""


class LLMConfigError(LLMError):
    """Configuration problem. Retrying will not help; fail fast."""


class LLMTransientError(LLMError):
    """Provider unavailable / rate limited / timed out (after SDK retries)."""


class LLMRequestError(LLMError):
    """The provider rejected this specific request (400/422)."""


class LLMBadOutputError(LLMError):
    """The model answered, but not with usable JSON."""


def _setting(name: str, layer: str | None, default: str | None = None) -> str | None:
    """Layer-specific value (L1_NAME) first, then the shared one (LLM_NAME)."""
    if layer:
        value = os.getenv(f"{layer}_{name}")
        if value not in (None, ""):
            return value
    value = os.getenv(f"LLM_{name}")
    return value if value not in (None, "") else default


class LLMClient:
    """Provider-agnostic client. Switch models with env vars only."""

    def __init__(self, layer: str | None = None):
        self.layer = layer.upper() if layer else None
        self.provider = os.getenv("LLM_PROVIDER", "deepseek").strip().lower()
        if self.provider not in PRESETS:
            raise LLMConfigError(
                f"Unknown LLM_PROVIDER '{self.provider}'. Use one of {list(PRESETS)}"
            )
        preset = PRESETS[self.provider]
        self.external = self.provider not in LOCAL_PROVIDERS
        self.model = _setting("MODEL", self.layer, preset["model"])
        base_url = os.getenv("LLM_BASE_URL") or preset["base_url"]

        if self.external:
            key = os.getenv("LLM_API_KEY") or os.getenv(preset["key_env"] or "LLM_API_KEY")
            if not key:
                raise LLMConfigError(
                    f"Missing LLM_API_KEY (or {preset['key_env']}) in .env"
                )
        else:
            key = "not-needed"

        try:
            self.max_tokens = int(_setting("MAX_TOKENS", self.layer, "1500"))
            # Ceiling for the one automatic bump after a truncated ("length") answer.
            self.max_tokens_cap = int(_setting("MAX_TOKENS_CAP", self.layer, "8000"))
            self.timeout = float(_setting("TIMEOUT", self.layer, "60"))
            self.max_retries = int(_setting("MAX_RETRIES", self.layer, "2"))
            self.temperature = float(_setting("TEMPERATURE", self.layer, "0.1"))
        except ValueError as e:
            raise LLMConfigError(f"Invalid numeric LLM setting: {e}") from None
        self.json_mode = _setting("JSON_MODE", self.layer, "1") == "1"
        self.thinking = (_setting("THINKING", self.layer, "disabled") or "").lower()
        self.effort = (_setting("EFFORT", self.layer, "high") or "").lower()
        if self.thinking not in ("enabled", "disabled"):
            raise LLMConfigError(f"THINKING must be enabled|disabled, got '{self.thinking}'")
        if self.effort not in ("low", "high", "max"):
            raise LLMConfigError(f"EFFORT must be low|high|max, got '{self.effort}'")

        # The SDK retries 408/409/429/5xx and connection errors with exponential backoff.
        self.client = OpenAI(
            api_key=key, base_url=base_url, timeout=self.timeout, max_retries=self.max_retries
        )
        self.usage = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0}
        self.last_usage: dict[str, int] = {}

    def __repr__(self) -> str:  # never include the key
        return (
            f"LLMClient(provider={self.provider}, model={self.model}, layer={self.layer}, "
            f"thinking={self.thinking if self.provider == 'deepseek' else 'n/a'}, "
            f"max_tokens={self.max_tokens}, json_mode={self.json_mode})"
        )

    # ------------------------------------------------------------------ public API
    def chat_json(self, system: str, user: str, retries: int = 2) -> dict:
        """Return one parsed JSON object. `retries` = extra re-asks when the JSON is unusable."""
        if self.external:  # scrub only when data leaves the machine
            system, user = scrub(system), scrub(user)
        if self.json_mode and "json" not in (system + user).lower():
            system += "\n\nReply with one JSON object and nothing else."  # DeepSeek needs "json"

        last_err: Exception | None = None
        max_tokens = self.max_tokens
        for _ in range(retries + 1):
            text, finish = self._complete(system, user, max_tokens)
            try:
                out = self._parse(text)
                if not isinstance(out, dict):
                    raise ValueError("top-level JSON value is not an object")
                return out
            except ValueError as e:
                last_err = e
                hint = ""
                if finish == "length":
                    # With thinking on, reasoning tokens count against max_tokens, so asking the
                    # model to "be shorter" is not enough: give the retry a bigger budget.
                    max_tokens = max(max_tokens, min(max_tokens * 2, self.max_tokens_cap))
                    hint = " It was cut off: keep it shorter."
                user += f"\n\nYour last reply was not valid JSON ({e}).{hint} Return ONLY one JSON object."
        raise LLMBadOutputError(
            f"LLM returned unusable JSON after {retries + 1} attempt(s): {last_err}"
        )

    # ------------------------------------------------------------------ internals
    def _request_kwargs(self, system: str, user: str, max_tokens: int | None = None) -> dict:
        kwargs: dict = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "max_tokens": max_tokens or self.max_tokens,
        }
        thinking_on = self.provider == "deepseek" and self.thinking == "enabled"
        if self.provider == "deepseek":
            # If "thinking" is omitted DeepSeek enables it by default, so always send it.
            extra: dict = {"thinking": {"type": self.thinking}}
            if thinking_on:
                extra["reasoning_effort"] = self.effort
            kwargs["extra_body"] = extra
        # DeepSeek ignores temperature only in THINKING mode. In non-thinking mode (Layer 1)
        # a low temperature makes the same incident get the same explanation.
        if not thinking_on:
            kwargs["temperature"] = self.temperature
        if self.json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        return kwargs

    def _complete(self, system: str, user: str, max_tokens: int | None = None) -> tuple[str, str | None]:
        started = time.monotonic()
        try:
            resp = self.client.chat.completions.create(
                **self._request_kwargs(system, user, max_tokens)
            )
        except (AuthenticationError, PermissionDeniedError, NotFoundError) as e:
            raise LLMConfigError(
                f"{self.provider} rejected the request (HTTP {e.status_code}): "
                f"check LLM_API_KEY / LLM_MODEL"
            ) from e
        except BadRequestError as e:
            raise LLMRequestError(f"{self.provider} rejected the request (HTTP {e.status_code})") from e
        except APIConnectionError as e:  # includes timeouts
            raise LLMTransientError(f"{self.provider} unreachable: {type(e).__name__}") from e
        except APIStatusError as e:
            if e.status_code == 402:  # DeepSeek: insufficient balance. Retrying will not help.
                raise LLMConfigError(f"{self.provider}: insufficient balance (HTTP 402)") from e
            if e.status_code == 429 or e.status_code >= 500:
                raise LLMTransientError(f"{self.provider} HTTP {e.status_code}") from e
            raise LLMRequestError(f"{self.provider} HTTP {e.status_code}") from e

        choice = resp.choices[0]
        self._record_usage(resp, choice, time.monotonic() - started)
        return choice.message.content or "", getattr(choice, "finish_reason", None)

    def _record_usage(self, resp, choice, seconds: float) -> None:
        u = getattr(resp, "usage", None)
        prompt = int(getattr(u, "prompt_tokens", 0) or 0)
        completion = int(getattr(u, "completion_tokens", 0) or 0)
        self.last_usage = {"prompt_tokens": prompt, "completion_tokens": completion}
        self.usage["calls"] += 1
        self.usage["prompt_tokens"] += prompt
        self.usage["completion_tokens"] += completion
        # Metadata only: prompts and answers can contain customer data and are never logged.
        log.info(
            "llm layer=%s model=%s prompt_tokens=%d completion_tokens=%d finish=%s ms=%d",
            self.layer, self.model, prompt, completion,
            getattr(choice, "finish_reason", None), int(seconds * 1000),
        )

    @staticmethod
    def _parse(text: str) -> dict:
        text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL).strip()
        text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.MULTILINE).strip()
        if not text:
            raise ValueError("empty content")
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            start, end = text.find("{"), text.rfind("}")  # prose around the object
            if start != -1 and end > start:
                try:
                    return json.loads(text[start : end + 1])
                except json.JSONDecodeError:
                    pass
            raise ValueError(str(e)) from None
