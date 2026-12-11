"""Tests for deterministic evidence query selection."""

import pytest

from verdict.layer1_perception.deterministic_planner import select_queries
from verdict.layer1_perception.evidence_queries import LIBRARY


@pytest.mark.parametrize(
    ("gap", "expected"),
    [
        (
            "Need authentication records",
            ("authentication_events",),
        ),
        (
            "Investigate failed logons",
            ("authentication_events",),
        ),
        (
            "Need Windows event 4624",
            ("authentication_events",),
        ),
        (
            "Identify the parent process",
            (
                "sysmon_process_creation",
                "windows_process_creation",
            ),
        ),
        (
            "Need command line evidence",
            (
                "sysmon_process_creation",
                "windows_process_creation",
            ),
        ),
        (
            "Investigate file creation",
            ("file_creation",),
        ),
        (
            "Identify created files",
            ("file_creation",),
        ),
        (
            "Need network connections",
            ("network_activity",),
        ),
        (
            "Need DNS records",
            ("network_activity",),
        ),
        (
            "Need high-severity alerts",
            ("high_severity_events",),
        ),
        (
            "Need authentication and network logs",
            (
                "authentication_events",
                "network_activity",
            ),
        ),
        (
            "NEED AUTHENTICATION RECORDS",
            ("authentication_events",),
        ),
    ],
)
def test_query_selection(gap, expected):
    assert select_queries(gap) == expected


def test_unknown_gap():
    assert select_queries("Need additional context") == ()


def test_invalid_inputs():
    for value in (None, 123, "", " ", {}):
        assert select_queries(value) == ()


def test_no_duplicate_queries():
    result = select_queries(
        "Authentication logons logins authentication"
    )

    assert result == ("authentication_events",)


def test_only_approved_queries():
    result = select_queries(
        "Authentication process file creation "
        "network high-severity alerts"
    )

    assert len(result) == 6
    assert set(result) <= set(LIBRARY)

def test_command_line_hyphen_variants():
    plain = select_queries("Need command line evidence")
    hyphenated = select_queries("Need command-line evidence")

    assert plain == hyphenated
    assert "sysmon_process_creation" in hyphenated