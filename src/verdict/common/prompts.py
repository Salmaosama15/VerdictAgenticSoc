"""Versioned prompt files. Prompts live in src/verdict/prompts/<name>.yaml.

Every prompt carries a `version` that is stored next to its output (e.g. in
ExplainedIncident.prompt_version), so a result can always be traced to the exact prompt text.
"""

import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import yaml

PROMPT_DIR = Path(__file__).resolve().parent.parent / "prompts"
_NAME_RE = re.compile(r"[a-z][a-z0-9_]*")
_REQUIRED = ("name", "version", "layer", "system")


@dataclass(frozen=True)
class Prompt:
    name: str
    version: str
    layer: str
    system: str
    description: str = ""


@cache
def load_prompt(name: str) -> Prompt:
    if not _NAME_RE.fullmatch(name):  # also blocks path traversal like "../x"
        raise ValueError(f"Invalid prompt name: {name!r}")
    path = PROMPT_DIR / f"{name}.yaml"
    if not path.is_file():
        raise FileNotFoundError(f"Prompt '{name}' not found at {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError(f"{path.name}: expected a mapping at the top level")
    missing = [k for k in _REQUIRED if not data.get(k)]
    if missing:
        raise ValueError(f"{path.name}: missing keys {missing}")
    if data["name"] != name:
        raise ValueError(f"{path.name}: name '{data['name']}' does not match the file name")
    return Prompt(
        name=name,
        version=str(data["version"]),
        layer=str(data["layer"]),
        system=str(data["system"]).strip(),
        description=str(data.get("description", "")),
    )
