import json
import re
from types import SimpleNamespace
from typing import ClassVar

from verdict.common.llm_client import LLMClient
from verdict.common.scrub import exception_audit, redact_structure, scrub


def test_password_redacted():
    assert "abc123" not in scrub("net use /user:x password=abc123")


def test_api_key_redacted():
    assert "sk-1234567890abcdefghij" not in scrub("key sk-1234567890abcdefghij")


def test_email_redacted():
    assert "bob@corp.com" not in scrub("user bob@corp.com logged in")


def test_scrub_removes_common_credentials_and_is_idempotent():
    secrets = (
        "password=hunter2 api_key=key-value Authorization: Bearer bearer-seed "
        "AKIA1234567890ABCDEF ghp_123456789012345678901234567890123456 "
        "xoxb-1234567890-1234567890-secretvalue "
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcdefabcdefabcdefabcdef "
        "https://alice:private@host.example.com NTLM=0123456789abcdef0123456789abcdef "
        "net use \\\\server\\share /user:DOMAIN\\alice "
        "ConvertTo-SecureString -String 'private phrase' "
        "--password=flag-secret -Pass other-secret /p:slash-secret"
    )

    redacted = scrub(secrets)

    assert all(
        secret not in redacted
        for secret in (
            "hunter2",
            "key-value",
            "bearer-seed",
            "AKIA1234567890ABCDEF",
            "ghp_123456789012345678901234567890123456",
            "xoxb-1234567890-1234567890-secretvalue",
            "eyJhbGciOiJIUzI1NiJ9",
            "alice:private",
            "0123456789abcdef0123456789abcdef",
            "DOMAIN\\alice",
            "private phrase",
            "flag-secret",
            "other-secret",
            "slash-secret",
        )
    )
    assert scrub(redacted) == redacted


def test_scrub_does_not_mangle_normal_commands():
    text = "ssh-keygen passwd -Pwd-lookalike --profile=/tmp/output"

    assert scrub(text) == text


def test_structured_redaction_masks_secret_values():
    value = {"password": "unseen", "message": "token=abc123", "event_id": "event-1"}

    assert redact_structure(value) == {
        "password": "[REDACTED]",
        "message": "token=[REDACTED]",
        "event_id": "event-1",
    }


def test_exception_audit_redacts_and_truncates():
    details = exception_audit(RuntimeError("password=secret " + "x" * 400))

    assert details["error_type"] == "RuntimeError"
    assert "secret" not in details["error_message"]
    assert len(details["error_message"]) == 300


def test_external_client_pseudonymizes_and_restores_identifiers(monkeypatch):
    class FakeCompletions:
        messages: ClassVar[list[list[dict[str, str]]]] = []

        @classmethod
        def create(cls, **kwargs):
            cls.messages.append(kwargs["messages"])
            sent_text = "\n".join(message["content"] for message in kwargs["messages"])
            placeholders = {
                category: re.search(rf"\b{category}_\d+\b", sent_text).group(0)
                for category in ("HOST", "USER", "IP_INT", "IP_EXT")
            }
            response = {
                "summary": " ".join(placeholders.values()) + " E1",
                "event_ids": ["E1"],
            }
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(response)))],
                usage=None,
            )

    fake_openai = SimpleNamespace(
        chat=SimpleNamespace(completions=FakeCompletions),
    )
    monkeypatch.setattr("verdict.common.llm_client.OpenAI", lambda **_kwargs: fake_openai)
    monkeypatch.setenv("LLM_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "local-test-key")
    monkeypatch.setenv("LLM_JSON_MODE", "0")

    client = LLMClient()
    client.pseudonymizer.register_host("host-secret")
    result = client.chat_json(
        "Return JSON.",
        'Host: host-secret User: alice-secret internal=10.1.2.3 public=8.8.8.8 '
        "password=prompt-secret E1",
    )
    sent = json.dumps(FakeCompletions.messages)

    assert "host-secret" not in sent
    assert "alice-secret" not in sent
    assert "10.1.2.3" not in sent
    assert "8.8.8.8" not in sent
    assert "prompt-secret" not in sent
    assert "HOST_1" in sent and "USER_1" in sent
    assert "IP_INT_1" in sent and "IP_EXT_1" in sent and "E1" in sent
    assert result["summary"] == "host-secret alice-secret 10.1.2.3 8.8.8.8 E1"


def test_local_provider_redacts_secrets_without_pseudonymizing(monkeypatch):
    class FakeCompletions:
        messages: ClassVar[list[list[dict[str, str]]]] = []

        @classmethod
        def create(cls, **kwargs):
            cls.messages.append(kwargs["messages"])
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content='{"summary":"ok"}'))],
                usage=None,
            )

    fake_openai = SimpleNamespace(
        chat=SimpleNamespace(completions=FakeCompletions),
    )
    monkeypatch.setattr("verdict.common.llm_client.OpenAI", lambda **_kwargs: fake_openai)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("LLM_JSON_MODE", "0")

    client = LLMClient()
    client.chat_json("Return JSON.", "Host: host-secret User: alice password=local-secret")
    sent = json.dumps(FakeCompletions.messages)

    assert "local-secret" not in sent
    assert "host-secret" in sent and "alice" in sent
    assert "HOST_1" not in sent and "USER_1" not in sent
