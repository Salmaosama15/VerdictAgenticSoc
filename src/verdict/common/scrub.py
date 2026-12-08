"""Secret scrubbing for text that leaves the machine (prompts sent to external LLMs).

Design rule: redact SECRETS only. Hostnames, users, IPs, file hashes, command lines and
attack tooling (mimikatz modules, encoded PowerShell, ...) are evidence and must survive.
Credentials typed on attack command lines (psexec -p, net user, /ntlm:, /ticket:) ARE
secrets: in a SOC they are often real, working passwords of the victim organisation.
E-mail local parts are replaced by a stable pseudonym, so the LLM can still tell users apart.
"""

import hashlib
import os
import re
from typing import Any

# Pseudonyms are stable for a given salt. Set SCRUB_SALT in .env so they cannot be reversed
# by hashing a list of known usernames.
_SALT = os.getenv("SCRUB_SALT", "verdict-default-salt")
_PSEUDO = re.compile(r"^user-[0-9a-f]{8}$")


def pseudonym(local_part: str) -> str:
    digest = hashlib.sha256(f"{_SALT}:{local_part.lower()}".encode("utf-8")).hexdigest()
    return f"user-{digest[:8]}"


def _email_sub(m: re.Match) -> str:
    local, domain = m.group(1), m.group(2)
    if _PSEUDO.match(local):  # already scrubbed: keep idempotent
        return m.group(0)
    return f"{pseudonym(local)}@{domain}"

# Names that usually hold a secret: api_key, access_token, db_password, client-secret, pwd ...
_KEYNAME = r"[\w.-]*(?:api[_-]?key|secret|token|passwd|password|pwd)"
# A quoted value (may contain spaces) or a bare value.
_VALUE = r"(?:\"[^\"]*\"|'[^']*'|\S+)"

PATTERNS: list[tuple[re.Pattern[str], Any]] = [  # replacement: str or function
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # key=value / key: value. (?![:=]) keeps mimikatz modules such as token::elevate.
    (
        re.compile(rf"(?i)\b({_KEYNAME})\b(\s*[=:]\s*)(?![:=]){_VALUE}"),
        r"\1\2[REDACTED]",
    ),
    # command-line flags: -password x, --pass=x, -pwd x
    (
        re.compile(rf"(?i)(\s--?(?:pass(?:word)?|pwd)(?:\s+|=)){_VALUE}"),
        r"\1[REDACTED]",
    ),
    # psexec / impacket / wmiexec style:  -u CORP\admin -p Summer2026!
    (re.compile(rf"(?i)(\s-u\s+\S+\s+-p\s+){_VALUE}"), r"\1[REDACTED]"),
    # schtasks / at style:  /u admin /p Summer2026!
    (re.compile(rf"(?i)(\s/u(?:ser)?[:\s]\s*\S+\s+/p[:\s]\s*){_VALUE}"), r"\1[REDACTED]"),
    # net user <name> <password> /add   (a following "/flag" or "*" is not a password)
    (re.compile(r"(?i)(\bnet1?(?:\.exe)?\s+user\s+\S+\s+)(?![/*])\S+"), r"\1[REDACTED]"),
    # mimikatz / Rubeus credential material: /ntlm:<hash> /rc4: /aes256: /ticket:<base64>
    (re.compile(r"(?i)(/(?:ntlm|rc4|aes128|aes256|ticket)[:=])\S+"), r"\1[REDACTED]"),
    # impacket -hashes LMHASH:NTHASH (also the ":NTHASH" form with an empty LM part)
    (re.compile(r"(?i)(\s-hashes\s+)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(Authorization\s*[:=]\s*(?:Basic|Digest|NTLM|Negotiate))\s+\S+"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        "[REDACTED_JWT]",
    ),
    # LM:NT hash pairs (pass-the-hash material). Single file hashes (MD5/SHA) are IoCs: kept.
    (re.compile(r"\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b"), "[REDACTED_NTLM_HASH]"),
    # Email: stable pseudonym for the person, real domain kept (useful for phishing analysis).
    (re.compile(r"\b([\w.+-]+)@([\w-]+(?:\.[\w-]+)+)\b"), _email_sub),
]


def scrub(text: str) -> str:
    """Remove secrets from text before it leaves the machine."""
    for pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def scrub_obj(obj: Any) -> Any:
    """Scrub every string inside a parsed JSON structure (dict / list / str)."""
    if isinstance(obj, str):
        return scrub(obj)
    if isinstance(obj, list):
        return [scrub_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: scrub_obj(v) for k, v in obj.items()}
    return obj
