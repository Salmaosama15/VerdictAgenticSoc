"""Provider-agnostic LLM client for any OpenAI-compatible API.

Switch provider/model with env vars only (see .env.example). Errors are split so callers can
react correctly:

    LLMConfigError     bad key / unknown model / unknown provider  -> fail fast, fix the setup
    LLMTransientError  timeout, rate limit, 5xx (after our retries) -> degrade, try again later
    LLMOutputError     the model never produced a valid JSON object -> degrade
    LLMError           base class; also used for other non-retryable API errors
"""

import json
import logging
import os
import re
import time

import openai
from dotenv import load_dotenv
from openai import OpenAI

from verdict.common.scrub import scrub

load_dotenv()
log = logging.getLogger(__name__)

PRESETS = {
    "deepseek": {
        "base_url": "https://api.deepseek.com",
        "model": "deepseek-chat",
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
PLACEHOLDERS = ("", "changeme")  # values copied from .env.example that mean "not set"
JSON_NUDGE = "\n\nYour last reply was not valid JSON. Return ONLY one JSON object."


class LLMError(Exception):
    """Base class for every error raised by LLMClient."""


class LLMConfigError(LLMError, RuntimeError):
    """Misconfiguration (key, model, provider). Retrying will not help."""


class LLMTransientError(LLMError):
    """Temporary failure (timeout, rate limit, 5xx) that outlived our retries."""


class LLMOutputError(LLMError, RuntimeError):
    """The model did not return a valid JSON object after all retries."""


def _env(name: str) -> str | None:
    value = os.getenv(name)
    return None if value is None or value.strip().lower() in PLACEHOLDERS else value.strip()


def _env_number(name: str, default: float, cast=int):
    raw = _env(name)
    if raw is None:
        return default
    try:
        return cast(raw)
    except ValueError as e:
        raise LLMConfigError(f"{name} must be a number, got '{raw}'") from e


class _NotAnObjectError(ValueError):
    """Valid JSON, but not a single JSON object."""


def _reject_constant(name: str):
    raise ValueError(f"non-finite number {name} is not allowed")


class LLMClient:
    """Provider-agnostic client. `layer` (e.g. "L1") allows a per-layer model: LLM_MODEL_L1."""

    def __init__(self, layer: str | None = None):
        self.layer = layer
        self.provider = os.getenv("LLM_PROVIDER", "openrouter")
        if self.provider not in PRESETS:
            raise LLMConfigError(
                f"Unknown LLM_PROVIDER '{self.provider}'. Use one of {list(PRESETS)}"
            )
        preset = PRESETS[self.provider]
        self.model = (
            (_env(f"LLM_MODEL_{layer}") if layer else None) or _env("LLM_MODEL") or preset["model"]
        )
        base_url = _env("LLM_BASE_URL") or preset["base_url"]
        key = _env(preset["key_env"]) if preset["key_env"] else "not-needed"
        if not key:
            raise LLMConfigError(f"Missing {preset['key_env']} in .env")

        self.max_tokens = _env_number("LLM_MAX_TOKENS", 1500)
        self.max_transient_retries = _env_number("LLM_MAX_RETRIES", 3)
        timeout = _env_number("LLM_TIMEOUT", 60.0, float)
        # max_retries=0: we do our own retries so we control backoff and error mapping.
        self.client = OpenAI(api_key=key, base_url=base_url, timeout=timeout, max_retries=0)
        self.external = self.provider not in LOCAL_PROVIDERS
        self.json_mode = os.getenv("LLM_JSON_MODE", "1") == "1"
        self.last_usage: dict[str, int] = {}
        self.total_usage: dict[str, int] = {"prompt_tokens": 0, "completion_tokens": 0, "calls": 0}
        self.usage = self.total_usage

    @staticmethod
    def _usage_value(usage, name: str) -> int:
        value = usage.get(name, 0) if isinstance(usage, dict) else getattr(usage, name, 0)
        return value if type(value) is int and value >= 0 else 0

    def chat_json(self, system: str, user: str, retries: int = 2) -> dict:
        """Return one parsed JSON object. `retries` = extra attempts after invalid JSON."""
        if self.external:  # scrub only when data leaves the machine
            system, user = scrub(system), scrub(user)
        base_user = user
        parse_failures = 0
        transient_failures = 0
        while True:
            try:
                content = self._complete(system, user)
            except LLMTransientError as e:
                transient_failures += 1
                if transient_failures > self.max_transient_retries:
                    raise
                delay = min(2 ** (transient_failures - 1), 8)
                log.warning(
                    "LLM transient error (%s); retry %s in %ss", e, transient_failures, delay
                )
                time.sleep(delay)
                continue
            try:
                return self._parse(content)
            except ValueError as e:
                parse_failures += 1
                if parse_failures > retries:
                    raise LLMOutputError(f"LLM returned invalid JSON after retries: {e}") from e
                user = base_user + JSON_NUDGE

    def _complete(self, system: str, user: str) -> str:
        """One API call. Maps provider exceptions to our error types. Never logs prompts."""
        kwargs = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.1,
            "max_tokens": self.max_tokens,
        }
        if self.json_mode:
            kwargs["response_format"] = {"type": "json_object"}  # prompt must contain "JSON"
        try:
            resp = self.client.chat.completions.create(**kwargs)
        except (
            openai.AuthenticationError,
            openai.PermissionDeniedError,
            openai.NotFoundError,
        ) as e:
            raise LLMConfigError(
                f"{type(e).__name__}: check API key and model '{self.model}'"
            ) from e
        except openai.BadRequestError as e:
            if self.json_mode:  # some models/providers reject response_format: retry without it
                log.warning("Provider rejected JSON mode; continuing without it")
                self.json_mode = False
                return self._complete(system, user)
            raise LLMError(f"BadRequestError: {e}") from e
        except (openai.APIConnectionError, openai.RateLimitError, openai.InternalServerError) as e:
            raise LLMTransientError(type(e).__name__) from e
        except openai.APIStatusError as e:
            status = e.status_code
            if status == 402:  # e.g. insufficient balance
                raise LLMConfigError(f"HTTP 402: provider account problem ({e})") from e
            if status in (408, 409, 429) or status >= 500:
                raise LLMTransientError(f"HTTP {status}") from e
            raise LLMError(f"HTTP {status}: {e}") from e

        usage = getattr(resp, "usage", None)
        self.last_usage = {
            "prompt_tokens": self._usage_value(usage, "prompt_tokens"),
            "completion_tokens": self._usage_value(usage, "completion_tokens"),
        }
        for key, value in self.last_usage.items():
            self.total_usage[key] += value
        self.total_usage["calls"] += 1

        if not resp.choices:
            raise LLMTransientError("empty response (no choices)")
        if getattr(resp.choices[0], "finish_reason", None) == "length":
            log.warning("LLM output hit max_tokens=%s; JSON may be cut off", self.max_tokens)
        return resp.choices[0].message.content or ""

    @staticmethod
    def _parse(text: str) -> dict:
        """Strip <think> blocks and code fences, then require ONE finite-number JSON object."""
        text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL).strip()
        text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.MULTILINE).strip()
        try:
            data = json.loads(text, parse_constant=_reject_constant)
        except (ValueError, RecursionError) as e:
            raise ValueError(str(e)) from e
        if not isinstance(data, dict):
            raise _NotAnObjectError(f"expected a JSON object, got {type(data).__name__}")
        return data
