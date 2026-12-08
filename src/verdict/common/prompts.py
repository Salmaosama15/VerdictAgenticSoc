"""Prompt registry shared by all layers.

Every prompt lives in src/verdict/prompts/<name>.yaml with a `version`. The version is stored
on every LLM output (prompt_version), so evaluation results can be traced to the exact prompt.
Rule: if you change the text of a prompt, bump its version.
"""

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

PROMPT_DIR = Path(__file__).resolve().parent.parent / "prompts"


@dataclass(frozen=True)
class Prompt:
    name: str
    version: str
    system: str
    layer: str = ""
    description: str = ""


@lru_cache(maxsize=None)
def load_prompt(name: str) -> Prompt:
    path = PROMPT_DIR / f"{name}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"Prompt '{name}' not found at {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    missing = [k for k in ("version", "system") if not data.get(k)]
    if missing:
        raise ValueError(f"Prompt '{name}' is missing {missing}")
    return Prompt(
        name=name,
        version=str(data["version"]),
        system=str(data["system"]).strip(),
        layer=str(data.get("layer", "")),
        description=str(data.get("description", "")),
    )
