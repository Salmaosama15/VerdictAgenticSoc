
"""Tests for NOna's shared stateless query validator."""

import pytest

from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.strict_query_guard import (
    validate_scoped_query,
)


HOSTS = {"host-a", "host-b"}

START = "2026-01-01T10:00:00Z"
END = "2026-01-01T14:00:00Z"


def make_query(**changes):

    query = {
        "tool": "get_events",
        "host": "host-a",
        "start": "2026-01-01T10:00:00Z",
        "end": "2026-01-01T10:10:00Z",
        "limit": 100,
    }

    query.update(changes)

    return query


def validate(query):

    return validate_scoped_query(
        query,
        HOSTS,
        START,
        END,
    )


def test_valid_query():

    result = validate(make_query())

    assert result["host"] == "host-a"
    assert result["source"] == "wazuh"


def test_limit_clamped():

    result = validate(make_query(limit=9999))

    assert result["limit"] == 200


def test_exact_two_hour_window():

    result = validate(make_query(
        end="2026-01-01T12:00:00Z"
    ))

    assert result["tool"] == "get_events"


def test_window_exceeds_two_hours():

    with pytest.raises(QueryGuardError):

        validate(make_query(
            end="2026-01-01T12:00:01Z"
        ))


def test_unsupported_tool():

    with pytest.raises(QueryGuardError):

        validate(make_query(tool="drop_table"))


def test_unauthorized_wildcard_host():

    with pytest.raises(QueryGuardError):

        validate(make_query(host="host-*"))


def test_unknown_parameter():

    with pytest.raises(QueryGuardError):

        validate(make_query(exec="invalid"))


def test_unknown_filter():

    with pytest.raises(QueryGuardError):

        validate(make_query(
            filters={"password": "example"}
        ))


def test_missing_end():

    query = make_query()
    del query["end"]

    with pytest.raises(QueryGuardError):

        validate(query)


def test_invalid_limit():

    with pytest.raises(QueryGuardError):

        validate(make_query(limit=-5))


def test_non_object_query():

    with pytest.raises(QueryGuardError):

        validate(["get_events"])


def test_outside_scope():

    with pytest.raises(QueryGuardError):

        validate(make_query(
            start="2026-01-01T09:59:00Z"
        ))


def test_literal_wildcard_filter():

    result = validate(make_query(
        filters={"image": "example*"}
    ))

    assert result["filters"]["image"] == [
        "example*"
    ]


def test_literal_sql_like_value():

    result = validate(make_query(
        filters={"command_line": "SELECT example"}
    ))

    assert result["filters"]["command_line"] == [
        "select example"
    ]


def test_unexpected_special_parameter():

    with pytest.raises(QueryGuardError):

        validate(make_query(
            process_guid="example"
        ))


def test_required_process_guid():

    with pytest.raises(QueryGuardError):

        validate(make_query(
            tool="get_process_tree"
        ))


def test_filter_normalization():

    result = validate(make_query(
        filters={
            "image": ["Example.EXE", "example.exe"]
        }
    ))

    assert result["filters"]["image"] == [
        "example.exe"
    ]
