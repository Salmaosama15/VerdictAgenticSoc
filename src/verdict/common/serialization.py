"""Strict, deterministic JSON conversion and atomic text output."""

from __future__ import annotations

import json
import math
import os
import tempfile
from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from datetime import UTC, date, datetime
from enum import Enum
from pathlib import Path
from types import NoneType
from typing import TypeAlias

from pydantic import BaseModel

JSONValue: TypeAlias = (
    NoneType
    | bool
    | int
    | float
    | str
    | list["JSONValue"]
    | dict[str, "JSONValue"]
)


class SerializationStats:
    """Counts values normalized during JSON conversion."""

    def __init__(self) -> None:
        self.non_finite_floats = 0


def _convert(value: object, stats: SerializationStats) -> JSONValue:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        stats.non_finite_floats += 1
        return None
    if isinstance(value, datetime):
        utc_value = (
            value.replace(tzinfo=UTC)
            if value.tzinfo is None
            else value.astimezone(UTC)
        )
        return utc_value.isoformat().replace("+00:00", "Z")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Enum):
        return _convert(value.value, stats)
    if isinstance(value, BaseModel):
        model_data = (
            value.model_dump(mode="python")
            if hasattr(value, "model_dump")
            else value.dict()
        )
        return _convert(model_data, stats)
    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _convert(getattr(value, field.name), stats)
            for field in fields(value)
        }
    if isinstance(value, Mapping):
        result: dict[str, JSONValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"JSON object keys must be strings, got {type(key).__name__}")
            result[key] = _convert(item, stats)
        return result
    if isinstance(value, (list, tuple)):
        return [_convert(item, stats) for item in value]
    if isinstance(value, (set, frozenset)):
        converted = [_convert(item, stats) for item in value]
        return sorted(
            converted,
            key=lambda item: json.dumps(item, ensure_ascii=False, sort_keys=True, allow_nan=False),
        )
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def to_jsonable(
    obj: object, *, stats: SerializationStats | None = None
) -> JSONValue:
    """Convert supported values to JSON primitives, counting non-finite floats as null."""
    return _convert(obj, stats if stats is not None else SerializationStats())


def dumps_strict(
    obj: object,
    *,
    indent: int | None = 2,
    stats: SerializationStats | None = None,
) -> str:
    """Serialize supported values to standards-compliant JSON."""
    return json.dumps(
        to_jsonable(obj, stats=stats),
        indent=indent,
        ensure_ascii=False,
        allow_nan=False,
    )


def atomic_write_text(path: str | Path, text: str) -> None:
    """Atomically replace a UTF-8 text file, preserving the old file on failure."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".tmp",
        dir=destination.parent,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as temporary_file:
            temporary_file.write(text)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.replace(temporary_name, destination)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
