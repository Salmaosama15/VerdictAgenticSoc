"""Adapter for Salma's shared L1 client. No second provider implementation."""


class PlannerConfigurationError(RuntimeError):
    """Shared client configuration requires explicit operator correction."""


class SharedPlannerClient:
    """Translate configuration errors while preserving the shared usage counters."""

    def __init__(self, client, config_error):
        self.client = client
        self.config_error = config_error
        self.external = client.external

    @property
    def usage(self):
        return self.client.usage

    def chat_json(self, system, user, retries=0):
        try:
            return self.client.chat_json(system=system, user=user, retries=retries)
        except self.config_error as exc:
            raise PlannerConfigurationError("Shared LLM configuration failed") from exc


def build_shared_client():
    """Load the team's client at runtime; dependency remains owned by Salma."""
    from verdict.common.llm_client import LLMClient, LLMConfigError

    try:
        return SharedPlannerClient(LLMClient(layer="L1"), LLMConfigError)
    except LLMConfigError as exc:
        raise PlannerConfigurationError("Shared LLM configuration failed") from exc


def usage_snapshot(client):
    """Read only nonnegative numeric provider-reported usage counters."""
    usage = getattr(client, "usage", None)
    if not isinstance(usage, dict):
        return {}
    return {
        key: usage[key] for key in ("calls", "prompt_tokens", "completion_tokens")
        if type(usage.get(key)) is int and usage[key] >= 0
    }


def usage_delta(before, after):
    return {key: after[key] - before[key] for key in before.keys() & after.keys() if after[key] >= before[key]}
