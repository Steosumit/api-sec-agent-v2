"""Skill discovery — locate skill markdown files under the skills/ directory.

The default directory is resolved relative to the repo root (the directory that
contains pyproject.toml). Tests can override via the ``skills_dir`` argument to
``discover_skill_files``.
"""

from __future__ import annotations

import logging
from pathlib import Path

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_SKILLS_DIR = _REPO_ROOT / "skills"


def default_skills_dir() -> Path:
    """Return the canonical skills directory (repo_root/skills)."""
    return _DEFAULT_SKILLS_DIR


def discover_skill_files(skills_dir: Path | None = None) -> list[Path]:
    """Return all ``*.md`` files in ``skills_dir`` (sorted for deterministic order).

    Returns an empty list if the directory does not exist (the loader then raises
    a RuntimeError downstream because no skills means no verifier trigger surface).
    """
    directory = skills_dir or _DEFAULT_SKILLS_DIR
    if not directory.exists():
        logger.warning("Skills directory does not exist: %s", directory)
        return []

    files = sorted(directory.glob("*.md"))
    if not files:
        logger.warning("No skill files (*.md) found in %s", directory)

    return files
