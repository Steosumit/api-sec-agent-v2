"""Skill dataclass and SkillIndex container.

A ``Skill`` is the parsed representation of one ``skills/*.md`` file: the YAML
frontmatter metadata plus the verbatim markdown body (used as-is for prompt
injection). ``Skill`` is frozen so the per-candidate seed list is immutable
once built.

``SkillIndex`` is the cached catalog built at first ``get_skill_index()`` call.
It owns a small API: ``all()`` returns the list of skills, ``get(id)`` looks up
by id, and ``match(candidate)`` delegates to ``match_for_finding`` (see
``matcher.py``).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from src.api_sec_agent.skills.yaml_formatter import SkillParseError, parse

if TYPE_CHECKING:
    from src.api_sec_agent.models import PrimaryFinding

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Skill:
    """One parsed skill file. Immutable after construction."""

    id: str
    name: str
    triggers: dict[str, Any]          # raw YAML dict; matcher reads what it needs
    body: str                         # full markdown body, untouched


class SkillIndex:
    """Catalog of skills keyed by ``id``."""

    def __init__(self, skills: list[Skill]) -> None:
        self._by_id: dict[str, Skill] = {s.id: s for s in skills}
        self._ordered: list[Skill] = list(skills)

    @classmethod
    def build(cls, files: list[Path]) -> "SkillIndex":
        """Strict construction: parse every file, log-and-skip failures.

        Raises ``RuntimeError`` if no files parsed successfully — without at
        least one skill the verifier has no trigger surface, so failing fast at
        boot is the correct behaviour.
        """
        loaded: list[Skill] = []
        for path in files:
            try:
                meta, body = parse(path)
                loaded.append(
                    Skill(
                        id=meta["id"],
                        name=meta["name"],
                        triggers=meta.get("triggers") or {},
                        body=body,
                    )
                )
            except (SkillParseError, OSError) as e:
                logger.warning("Skipping skill file %s: %s", path, e)

        if not loaded:
            raise RuntimeError(
                "No skills loaded — check skills/ directory and YAML frontmatter"
            )

        logger.info("Loaded %d skill(s): %s", len(loaded), [s.id for s in loaded])
        return cls(loaded)

    def all(self) -> list[Skill]:
        """Return all skills in load order (deterministic)."""
        return list(self._ordered)

    def get(self, skill_id: str) -> Skill | None:
        """Lookup by id, or None."""
        return self._by_id.get(skill_id)

    def ids(self) -> list[str]:
        return [s.id for s in self._ordered]

    def match(self, candidate: "PrimaryFinding") -> list[Skill]:
        """Convenience proxy to ``match_for_finding`` against this index.

        Returns only the matched Skills (trigger metadata discarded).
        """
        from src.api_sec_agent.skills.matcher import match_for_finding

        logger.debug("Matching candidate %s against %d skills", candidate.id, len(self._ordered))
        return [skill for skill, _trigger in match_for_finding(candidate, self._ordered)]
