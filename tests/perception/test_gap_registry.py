"""Regression tests for stable evidence gap identifiers."""

import pytest

from verdict.layer1_perception.gap_registry import GapRegistry


def test_initial_gap_ids():

    registry = GapRegistry()

    gaps = registry.sync([
        "Authentication evidence",
        "Process evidence",
    ])

    assert gaps == {
        "gap-1": "Authentication evidence",
        "gap-2": "Process evidence",
    }


def test_duplicate_gaps():

    registry = GapRegistry()

    gaps = registry.sync([
        "Process evidence",
        "process evidence",
        " Process evidence ",
    ])

    assert gaps == {
        "gap-1": "Process evidence",
    }


def test_stable_ids_across_iterations():

    registry = GapRegistry()

    registry.sync(["First", "Second", "Third"])

    gaps = registry.sync(["Second", "Third"])

    assert gaps == {
        "gap-2": "Second",
        "gap-3": "Third",
    }


def test_new_gap_does_not_reuse_id():

    registry = GapRegistry()

    registry.sync(["First", "Second"])

    gaps = registry.sync(["Second", "New"])

    assert gaps == {
        "gap-2": "Second",
        "gap-3": "New",
    }


def test_reopened_gap_keeps_id():

    registry = GapRegistry()

    registry.sync(["First", "Second"])
    registry.sync(["Second"])

    gaps = registry.sync(["First", "Second"])

    assert gaps["gap-1"] == "First"


def test_original_description_preserved():

    registry = GapRegistry()

    registry.sync(["Need Authentication Logs"])
    registry.sync(["need authentication logs"])

    assert registry.description("gap-1") == (
        "Need Authentication Logs"
    )


def test_empty_and_invalid_gaps():

    registry = GapRegistry()

    assert registry.sync([]) == {}
    assert registry.sync(None) == {}

    assert registry.sync([
        "",
        " ",
        None,
        123,
    ]) == {}


def test_unknown_gap():

    registry = GapRegistry()

    with pytest.raises(KeyError):
        registry.description("gap-999")


def test_independent_investigations():

    first = GapRegistry()
    second = GapRegistry()

    first.sync(["First incident"])

    assert second.sync(["Second incident"]) == {
        "gap-1": "Second incident",
    }
