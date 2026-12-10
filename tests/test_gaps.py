from verdict.perception.gaps import (
    DEGRADED_GAP,
    fetchable_gaps,
    has_degraded_gap,
    is_degraded_gap,
    preserve_degraded_gap,
)


def test_is_degraded_gap_ignores_case_and_spaces():
    assert is_degraded_gap(DEGRADED_GAP)
    assert is_degraded_gap("  " + DEGRADED_GAP.upper() + " ")
    assert not is_degraded_gap("parent process tree on WIN-01")
    assert not is_degraded_gap(None)  # type: ignore[arg-type]


def test_fetchable_gaps_excludes_the_degraded_marker():
    assert fetchable_gaps([DEGRADED_GAP, "need auth logs"]) == ["need auth logs"]
    assert fetchable_gaps([DEGRADED_GAP]) == []
    assert fetchable_gaps(None) == []


def test_fetcher_cannot_clear_degraded_with_empty_list():
    assert preserve_degraded_gap([DEGRADED_GAP], []) == [DEGRADED_GAP]


def test_fetcher_cannot_clear_degraded_by_forgetting_it():
    assert preserve_degraded_gap([DEGRADED_GAP, "a"], ["a"]) == ["a", DEGRADED_GAP]


def test_nothing_added_when_not_degraded():
    assert preserve_degraded_gap(["a"], []) == []
    assert preserve_degraded_gap(None, None) == []


def test_not_duplicated_when_still_present():
    assert preserve_degraded_gap([DEGRADED_GAP], [DEGRADED_GAP]) == [DEGRADED_GAP]
    assert has_degraded_gap(preserve_degraded_gap([DEGRADED_GAP], []))
