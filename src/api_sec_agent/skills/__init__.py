"""Skill loader package.

The SkillIndex is a module-global singleton built lazily on the first
``get_skill_index()`` call (which scans ``skills/*.md`` once via
``yaml_formatter.parse`` and caches the result). Test code can reset the
singleton with ``reload_skill_index``.

Public surface:
    - ``Skill`` — frozen dataclass for one parsed skill file
    - ``SkillIndex`` — catalog of all loaded skills
    - ``get_skill_index()`` — cached singleton accessor
    - ``reload_skill_index()`` — force a rescan (test/refresh)
    - ``match_for_finding`` — pure trigger matcher, no observation surface
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from src.api_sec_agent.skills.index import Skill, SkillIndex
from src.api_sec_agent.skills.loader import discover_skill_files, default_skills_dir
from src.api_sec_agent.skills.matcher import match_for_finding, match_for_finding_detailed

if TYPE_CHECKING:
    from src.api_sec_agent.models import PrimaryFinding

logger = logging.getLogger(__name__)

_INDEX_SINGLETON: SkillIndex | None = None


def get_skill_index() -> SkillIndex:
    """Return the cached SkillIndex singleton.

    First call scans ``skills/*.md`` (default repo-root/skills). Subsequent
    calls return the same instance — there is no file-watch refresh. Tests
    should call ``reload_skill_index`` after mutating the skill directory.
    """
    global _INDEX_SINGLETON
    if _INDEX_SINGLETON is None:
        files = discover_skill_files(default_skills_dir())
        _INDEX_SINGLETON = SkillIndex.build(files)
    return _INDEX_SINGLETON


def reload_skill_index() -> SkillIndex:
    """Force a rescan and replace the singleton. Used by tests."""
    global _INDEX_SINGLETON
    files = discover_skill_files(default_skills_dir())
    _INDEX_SINGLETON = SkillIndex.build(files)
    return _INDEX_SINGLETON


__all__ = [
    "Skill",
    "SkillIndex",
    "get_skill_index",
    "reload_skill_index",
    "match_for_finding",
    "match_for_finding_detailed",
    "discover_skill_files",
]
