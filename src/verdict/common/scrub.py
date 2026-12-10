"""Secret redaction and per-client pseudonymization for model-bound text."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping

_SECRET_FIELD_RE = re.compile(
    r"""(?ix)
    (?P<prefix>["']?[\w.-]*(?:api[_-]?key|secret|token|passwd|password|pwd|credential|
        authorization|ntlm(?:[_-]?hash)?|lm[_-]?hash)[\w.-]*["']?\s*[:=]\s*)
    (?P<value>"[^"]*"|'[^']*'|[^\s,;}]+)
    """
)
_PASSWORD_FLAG_RE = re.compile(
    r"""(?ix)
    (?<!\S)(?P<prefix>--password|--passwd|--pwd|--pass|--p|-[pP]ass(?:word)?|-[pP]wd|-[pP]|/p)
    (?P<separator>=|:|\s+)
    (?P<value>"[^"]*"|'[^']*'|[^\s]+)
    """
)
_PATTERNS = (
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
        "[REDACTED_KEY]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(
            r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"
        ),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(r"(?i)(https?://|ftp://)([^/@\s]+@)"),
        r"\1[REDACTED]@",
    ),
    (
        re.compile(r"(?im)(Authorization\s*:\s*(?:Basic|Bearer)\s+)\S+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*"),
        "Bearer [REDACTED]",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "[EMAIL]"),
    (
        re.compile(r"(?i)\b(?:ntlm|lm)(?:[_ -]?hash)?\s*[:=]\s*[0-9a-f]{32}\b"),
        "hash=[REDACTED]",
    ),
    (
        re.compile(r"(?i)(\bConvertTo-SecureString\b.*?\s+-String\s+)(\"[^\"]*\"|'[^']*'|\S+)"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(\bnet\s+use\b[^\r\n]*?\s+/user:)(\"[^\"]*\"|'[^']*'|\S+)"),
        r"\1[REDACTED]",
    ),
)
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_RE = re.compile(r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,}[A-Fa-f0-9:]{0,4}(?![A-Fa-f0-9:])")
_FIELD_VALUE_RE = re.compile(
    r"""(?ix)
    (?P<prefix>["']?(?:host|hostname|computer(?:name)?|agent(?:\.name)?|
        user|username|account(?:name)?|targetusername|subjectusername)
        ["']?\s*[:=]\s*)
    (?P<value>"[^"]*"|'[^']*'|[^\s,;}]+)
    """
)
_DOMAIN_USER_RE = re.compile(
    r"(?<![\w.])(?!(?:[A-Za-z]:\\))[A-Za-z0-9][A-Za-z0-9._-]*\\[A-Za-z0-9][A-Za-z0-9._$-]*"
)
_PLACEHOLDER_RE = re.compile(r"\b(?:IP_(?:INT|EXT)_\d+|USER_\d+|HOST_\d+)\b")
_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)^[\w.-]*(?:api[_-]?key|secret|token|passwd|password|pwd|credential|"
    r"authorization|ntlm(?:[_-]?hash)?|lm[_-]?hash)[\w.-]*$"
)


def _redact_match(match: re.Match[str]) -> str:
    value = match.group("value")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        replacement = f"{value[0]}[REDACTED]{value[0]}"
    else:
        replacement = "[REDACTED]"
    return f"{match.group('prefix')}{replacement}"


def scrub(text: str) -> str:
    """Redact common credentials and tokens without rewriting ordinary arguments."""
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    text = _SECRET_FIELD_RE.sub(_redact_match, text)
    return _PASSWORD_FLAG_RE.sub(_redact_match, text)


def redact_structure(value: object) -> object:
    """Recursively redact secrets in text and values of secret-named fields."""
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, Mapping):
        return {
            key: (
                "[REDACTED]"
                if (
                    isinstance(key, str)
                    and _SENSITIVE_FIELD_RE.fullmatch(key)
                    and isinstance(item, str)
                )
                else redact_structure(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_structure(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_structure(item) for item in value)
    if isinstance(value, set):
        return {redact_structure(item) for item in value}
    return value


def exception_audit(exc: Exception, *, max_chars: int = 300) -> dict[str, str]:
    """Return bounded, redacted exception details suitable for audit metadata."""
    return {
        "error_type": type(exc).__name__,
        "error_message": scrub(str(exc))[:max_chars],
    }


class Pseudonymizer:
    """Maintain stable local-only identity placeholders for one model client."""

    def __init__(self) -> None:
        self._forward: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, str] = {}
        self._counts: dict[str, int] = {}

    def _placeholder(self, category: str, original: str) -> str:
        key = (category, original.casefold())
        existing = self._forward.get(key)
        if existing is not None:
            return existing
        self._counts[category] = self._counts.get(category, 0) + 1
        if category == "ip_internal":
            placeholder = f"IP_INT_{self._counts[category]}"
        elif category == "ip_external":
            placeholder = f"IP_EXT_{self._counts[category]}"
        else:
            placeholder = f"{category.upper()}_{self._counts[category]}"
        self._forward[key] = placeholder
        self._reverse[placeholder] = original
        return placeholder

    def register_host(self, hostname: str) -> str:
        """Register a scoped hostname before any model request is made."""
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            return self._placeholder("host", hostname)
        category = "ip_internal" if address.is_private or address.is_loopback else "ip_external"
        return self._placeholder(category, str(address))

    def pseudonymize(self, text: str) -> str:
        """Replace IPs, named identities, and scoped hostnames with stable placeholders."""
        text = _IPV6_RE.sub(self._replace_ip, text)
        text = _IPV4_RE.sub(self._replace_ip, text)
        text = _FIELD_VALUE_RE.sub(self._replace_field, text)
        text = _DOMAIN_USER_RE.sub(
            lambda match: self._placeholder("user", match.group(0).split("\\", 1)[1]),
            text,
        )
        for (category, _), placeholder in self._forward.items():
            if category == "host":
                original = self._reverse[placeholder]
                text = re.sub(
                    rf"(?<![\w.-]){re.escape(original)}(?![\w.-])",
                    placeholder,
                    text,
                    flags=re.IGNORECASE,
                )
        return text

    def restore(self, text: str) -> str:
        """Restore locally held placeholders in a model-returned string."""
        for placeholder, original in self._reverse.items():
            text = re.sub(
                rf"\b{re.escape(placeholder)}\b",
                lambda _, restored=original: restored,
                text,
            )
        return text

    def restore_value(self, value: object) -> object:
        """Restore placeholders in JSON string values without changing its shape."""
        if isinstance(value, str):
            return self.restore(value)
        if isinstance(value, list):
            return [self.restore_value(item) for item in value]
        if isinstance(value, dict):
            return {key: self.restore_value(item) for key, item in value.items()}
        return value

    def _replace_ip(self, match: re.Match[str]) -> str:
        value = match.group(0)
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return value
        category = "ip_internal" if address.is_private or address.is_loopback else "ip_external"
        return self._placeholder(category, str(address))

    def _replace_field(self, match: re.Match[str]) -> str:
        prefix = match.group("prefix")
        value = match.group("value")
        quote = value[0] if len(value) >= 2 and value[0] == value[-1] else ""
        original = value[1:-1] if quote else value
        if _PLACEHOLDER_RE.fullmatch(original):
            return match.group(0)
        key = re.search(r"[A-Za-z.]+", prefix)
        field_name = key.group(0).casefold() if key else ""
        category = "user" if field_name in {
            "user",
            "username",
            "account",
            "accountname",
            "targetusername",
            "subjectusername",
        } else "host"
        placeholder = self._placeholder(category, original)
        replacement = f"{quote}{placeholder}{quote}" if quote else placeholder
        return f"{prefix}{replacement}"
