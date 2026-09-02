"""Strict YAML-frontmatter parser for skill markdown files.

A skill file has the form:

    ---
    id: <str>
    name: <str>
    triggers:
      finding_types: [<str>, ...]            # required
      url_patterns: [<str regex>, ...]      # optional
      owasp_categories: [<str>, ...]        # optional
      keywords: [<str>, ...]                # optional
    ---
    <markdown body, kept verbatim>

``parse`` returns ``(meta_dict, body_str)``. On any structural failure it raises
``SkillParseError`` so the loader can log-and-skip the file rather than crash
the verifier.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

_FRONTMATTER_RE = re.compile(r"\A---\s*\n(?P<meta>.*?)\n---\s*\n(?P<body>.*)\Z", re.DOTALL)

REQUIRED_KEYS: tuple[str, ...] = ("id", "name", "triggers")
REQUIRED_TRIGGER_KEYS: tuple[str, ...] = ("finding_types",)


class SkillParseError(ValueError):
    """Raised when a skill file is missing required YAML frontmatter keys."""


def parse(file_path: Path, text: str | None = None) -> tuple[dict[str, Any], str]:
    """Parse a skill markdown file into (meta, body).

    ``text`` may be supplied explicitly for tests; otherwise it is read from
    ``file_path``. Strict contract: any missing required key raises
    ``SkillParseError`` — there is no lenient fallback.

    Required top-level keys: ``id``, ``name``, ``triggers``.
    Required nested key: ``triggers.finding_types``.
    """
    if text is None:
        text = file_path.read_text()

    match = _FRONTMATTER_RE.match(text)
    if match is None:
        raise SkillParseError(
            f"{file_path}: missing YAML frontmatter (expected '---\\n...\\n---\\n<body>')"
        )

    meta_yaml = match.group("meta")
    body = match.group("body")

    try:
        meta = yaml.safe_load(meta_yaml) or {}
    except yaml.YAMLError as e:
        raise SkillParseError(f"{file_path}: invalid YAML frontmatter: {e}") from e

    if not isinstance(meta, dict):
        raise SkillParseError(f"{file_path}: frontmatter must be a mapping, got {type(meta).__name__}")

    for key in REQUIRED_KEYS:
        if key not in meta:
            raise SkillParseError(f"{file_path}: missing required key '{key}'")

    triggers = meta.get("triggers")
    if not isinstance(triggers, dict):
        raise SkillParseError(
            f"{file_path}: 'triggers' must be a mapping, got {type(triggers).__name__}"
        )

    for key in REQUIRED_TRIGGER_KEYS:
        if key not in triggers:
            raise SkillParseError(f"{file_path}: missing required key 'triggers.{key}'")

    if not isinstance(triggers.get("finding_types"), list) or not triggers["finding_types"]:
        raise SkillParseError(
            f"{file_path}: 'triggers.finding_types' must be a non-empty list"
        )

    if not isinstance(meta.get("id"), str) or not meta["id"]:
        raise SkillParseError(f"{file_path}: 'id' must be a non-empty string")

    if not isinstance(meta.get("name"), str) or not meta["name"]:
        raise SkillParseError(f"{file_path}: 'name' must be a non-empty string")

    return meta, body
