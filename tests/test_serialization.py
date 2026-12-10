import json
import math
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import BaseModel

from verdict.common import serialization
from verdict.common.serialization import (
    SerializationStats,
    atomic_write_text,
    dumps_strict,
    to_jsonable,
)


@dataclass
class NestedRecord:
    created_at: datetime
    labels: set[str]
    path: Path


class NestedModel(BaseModel):
    record: NestedRecord
    values: tuple[int, ...]


def test_to_jsonable_handles_nested_supported_types(tmp_path: Path) -> None:
    record = NestedRecord(
        created_at=datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=2))),
        labels={"zeta", "alpha"},
        path=tmp_path / "artifact.json",
    )
    converted = to_jsonable(NestedModel(record=record, values=(2, 1)))

    assert converted == {
        "record": {
            "created_at": "2025-12-31T22:00:00Z",
            "labels": ["alpha", "zeta"],
            "path": str(tmp_path / "artifact.json"),
        },
        "values": [2, 1],
    }


def test_non_finite_floats_become_null_and_are_counted() -> None:
    stats = SerializationStats()
    rendered = dumps_strict({"nan": math.nan, "positive": math.inf, "negative": -math.inf}, stats=stats)

    assert json.loads(rendered, parse_constant=lambda value: pytest.fail(value)) == {
        "nan": None,
        "positive": None,
        "negative": None,
    }
    assert stats.non_finite_floats == 3


def test_unknown_type_is_not_serialized_as_a_string() -> None:
    class Unsupported:
        pass

    with pytest.raises(TypeError, match="Unsupported"):
        dumps_strict(Unsupported())


def test_atomic_write_preserves_previous_file_and_cleans_temp_on_replace_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "result.json"
    destination.write_text("previous", encoding="utf-8")

    def fail_replace(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(serialization.os, "replace", fail_replace)
    with pytest.raises(OSError, match="replace failed"):
        atomic_write_text(destination, "replacement")

    assert destination.read_text(encoding="utf-8") == "previous"
    assert list(tmp_path.iterdir()) == [destination]
