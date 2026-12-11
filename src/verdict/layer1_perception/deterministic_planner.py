"""Deterministic evidence query selection for NOna."""

import re

RULES = (
    (
        r"\b(authentication|logons?|logins?|sign.in|4624|4625)\b",
        ("authentication_events",),
    ),
    (
        (
            r"\b(process(?:es)?|parent process|child process|"
            r"command[- ]lines?|4688)\b"
        ),
        (
            "sysmon_process_creation",
            "windows_process_creation",
        ),
    ),
    (
        (
            r"\b(file creation|file writes?|files? created|"
            r"created files?|targetfilename)\b"
        ),
        ("file_creation",),
    ),
    (
        (
            r"\b(network|connections?|communication|"
            r"dns|traffic|destination ip|source ip)\b"
        ),
        ("network_activity",),
    ),
    (
        (
            r"\b(high.severity|critical alerts?|"
            r"severe alerts?)\b"
        ),
        ("high_severity_events",),
    ),
)


def select_queries(gap):
    """Return approved query names matching an evidence gap."""

    if not isinstance(gap, str):
        return ()

    text = gap.strip().lower()

    if not text:
        return ()

    selected = []

    for pattern, query_names in RULES:
        if re.search(pattern, text):
            for name in query_names:
                if name not in selected:
                    selected.append(name)

    return tuple(selected)
