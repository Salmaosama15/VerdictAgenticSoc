"""Tests for the approved evidence query library."""

import pytest

from verdict.layer1_perception.evidence_queries import (
    LIBRARY,
    build_library_query,
    library_catalog,
)
from verdict.layer1_perception.query_guard import QueryGuardError

HOSTS = {"host-a", "host-b"}

START = "2026-01-01T10:00:00Z"
END = "2026-01-01T12:00:00Z"


def make_request(name="authentication_events", **changes):

    request = {
        "query_name": name,
        "host": "host-a",
        "start": "2026-01-01T10:00:00Z",
        "end": "2026-01-01T10:05:00Z",
        "limit": 100,
    }

    request.update(changes)

    return request


def build(request):

    return build_library_query(
        request,
        HOSTS,
        START,
        END,
    )


@pytest.mark.parametrize(
    ("name", "expected_tool"),
    [
        ("authentication_events", "get_events"),
        ("sysmon_process_creation", "get_events"),
        ("windows_process_creation", "get_events"),
        ("file_creation", "get_file_writes"),
        ("network_activity", "get_network"),
        ("high_severity_events", "get_high_severity"),
    ],
)
def test_approved_queries(name, expected_tool):

    result = build(make_request(name))

    assert result["tool"] == expected_tool
    assert result["host"] == "host-a"
    assert result["source"] == "wazuh"


def test_authentication_filters():

    result = build(make_request())

    assert set(result["filters"]["windows_event_id"]) == {
        "4624",
        "4625",
    }

    assert result["filters"]["provider"] == [
        "microsoft-windows-security-auditing"
    ]


def test_unknown_query():

    with pytest.raises(QueryGuardError):
        build(make_request("unknown_query"))


def test_filter_override_rejected():

    with pytest.raises(QueryGuardError):
        build(make_request(
            filters={"windows_event_id": "9999"}
        ))


def test_unauthorized_host():

    with pytest.raises(QueryGuardError):
        build(make_request(host="outside-host"))


def test_outside_time_scope():

    with pytest.raises(QueryGuardError):
        build(make_request(
            start="2026-01-01T09:00:00Z"
        ))


def test_limit_clamping():

    result = build(make_request(limit=9999))

    assert result["limit"] == 200


def test_missing_fields():

    request = make_request()

    del request["start"]

    with pytest.raises(QueryGuardError):
        build(request)


def test_catalog_matches_registry():

    names = {
        item["query_name"]
        for item in library_catalog()
    }

    assert names == set(LIBRARY)


def test_catalog_does_not_modify_registry():

    catalog = library_catalog()

    catalog[0]["related_techniques"].append("T9999")

    assert "T9999" not in (
        LIBRARY["authentication_events"].related_techniques
    )
