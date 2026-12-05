import re

PATTERNS = [
    (
        re.compile(r"(?i)(api[_-]?key|secret|token|passwd|password|pwd)\s*[=:]\s*\S+"),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
        ),
        "[REDACTED_KEY]",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]+"), "Bearer [REDACTED]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "[EMAIL]"),
    (re.compile(r"(?i)(\s-p(?:ass(?:word)?)?\s+)\S+"), r"\1[REDACTED]"),
]


def scrub(text: str) -> str:
    """Remove secrets from text before it leaves the machine."""
    for pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)
    return text
