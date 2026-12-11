import json
import os
import re

from dotenv import load_dotenv
from openai import APIConnectionError, APIStatusError, APITimeoutError, OpenAI

from verdict.common.scrub import Pseudonymizer, scrub

load_dotenv()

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


class LLMConfigError(RuntimeError):
    """Raised when an LLM provider cannot be configured safely."""


class LLMProviderError(RuntimeError):
    """Raised for network or provider failures, without exposing provider response bodies."""


class LLMResponseError(RuntimeError):
    """Raised when the provider fails to return a JSON object after retries."""


class _InvalidLLMJSON(ValueError):
    """ValueError subtype so the client can retry malformed and non-object JSON."""


class LLMClient:
    """Provider-agnostic client. Switch models with env vars only."""

    def __init__(self, layer: str | None = None):
        self.layer = layer
        self.pseudonymizer = Pseudonymizer()
        self.usage = {
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
        }
        self.provider = os.getenv("LLM_PROVIDER", "openrouter")
        if self.provider not in PRESETS:
            raise LLMConfigError(
                f"Unknown LLM_PROVIDER '{self.provider}'. Use one of {list(PRESETS)}"
            )
        preset = PRESETS[self.provider]
        self.model = os.getenv("LLM_MODEL", preset["model"])
        base_url = os.getenv("LLM_BASE_URL", preset["base_url"])
        key_env = preset["key_env"]
        key = os.getenv(key_env) if key_env else "not-needed"
        if not key:
            raise LLMConfigError(f"Missing {key_env} in .env")
        self.client = OpenAI(api_key=key, base_url=base_url, timeout=60)
        self.external = self.provider not in LOCAL_PROVIDERS

    @staticmethod
    def _usage_value(usage, name: str) -> int:
        if usage is None:
            return 0
        if isinstance(usage, dict):
            value = usage.get(name, 0)
        else:
            value = getattr(usage, name, 0)
        return value if type(value) is int and value >= 0 else 0

    def _record_usage(self, response) -> None:
        usage = getattr(response, "usage", None)
        self.usage["calls"] += 1
        self.usage["prompt_tokens"] += self._usage_value(usage, "prompt_tokens")
        self.usage["completion_tokens"] += self._usage_value(usage, "completion_tokens")

    def chat_json(self, system: str, user: str, retries: int = 2) -> dict:
        system, user = scrub(system), scrub(user)
        if self.external:
            system = self.pseudonymizer.pseudonymize(system)
            user = self.pseudonymizer.pseudonymize(user)
        last_err = None
        for _ in range(retries + 1):
            kwargs = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "temperature": 0.1,
            }
            if os.getenv("LLM_JSON_MODE", "1") == "1":
                kwargs["response_format"] = {
                    "type": "json_object"
                }  # prompt must contain the word JSON
            try:
                resp = self.client.chat.completions.create(**kwargs)
            except (
                APIConnectionError,
                APIStatusError,
                APITimeoutError,
                TimeoutError,
                ConnectionError,
            ) as exc:
                raise LLMProviderError("LLM provider request failed") from exc
            self._record_usage(resp)
            try:
                parsed = self._parse(resp.choices[0].message.content)
                if self.external:
                    return self.pseudonymizer.restore_value(parsed)
                return parsed
            except ValueError as e:
                last_err = e
                user += "\n\nYour last reply was not valid JSON. Return ONLY one JSON object."
        raise LLMResponseError("LLM returned invalid JSON after retries") from last_err

    @staticmethod
    def _parse(text: str) -> dict[str, object]:
        text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL).strip()
        text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.MULTILINE).strip()
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(str(e))
        if not isinstance(parsed, dict):
            raise _InvalidLLMJSON("LLM response must be a JSON object")
        return parsed
