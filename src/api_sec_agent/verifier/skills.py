"""Skill loader — scans skills/*.md, matches a PrimaryFinding, renders guidance.

Per docs/verifier_workflow.drawio:32-60, the loader:
- scans skills/ once per process (cached singleton via lru_cache)
- matches a PrimaryFinding by triggers.type / triggers.owasp / triggers.url_pattern
- renders a RELEVANT SKILL GUIDANCE block clipped to MAX_SKILL_CHARS
"""

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from src.api_sec_agent.models import PrimaryFinding

SKILLS_DIR = Path(__file__).resolve().parents[3] / "skills"
MAX_SKILL_CHARS = 10000


@dataclass(frozen=True)
class Skill:
    """A parsed skill file (frontmatter + body)."""

    name: str
    version: str
    description: str
    triggers: dict
    body: str
    source_path: Path

    def matches(self, candidate: PrimaryFinding) -> bool:
        """True if any trigger key matches (type / owasp / url_pattern).

        Missing keys never match. All three keys are optional; a skill with
        no triggers will never match any candidate.
        """
        t = self.triggers or {}
        if candidate.type in (t.get("type") or []):
            return True
        if candidate.owasp_category in (t.get("owasp") or []):
            return True
        pat = t.get("url_pattern") or ""
        if pat and candidate.url and re.search(pat, candidate.url):
            return True
        return False


def _parse_one(path: Path) -> Skill:
    """Parse a single skill markdown file with YAML frontmatter."""
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        raise ValueError(f"{path}: missing YAML frontmatter (must start with '---')")
    end = text.find("\n---", 3)
    if end == -1:
        raise ValueError(f"{path}: unterminated YAML frontmatter")
    fm = yaml.safe_load(text[3:end]) or {}
    body = text[end + 4 :].lstrip("\n")
    return Skill(
        name=fm.get("name") or path.stem,
        version=fm.get("version") or "0.0.0",
        description=fm.get("description") or "",
        triggers=fm.get("triggers") or {},
        body=body,
        source_path=path,
    )


@lru_cache(maxsize=1)
def get_skill_index() -> tuple[Skill, ...]:
    """Cached singleton — scans skills/ once per process."""
    paths = sorted(SKILLS_DIR.glob("*.md"))
    return tuple(_parse_one(p) for p in paths)


def index_match(candidate: PrimaryFinding) -> Skill | None:
    """First matching skill (filename-sorted), or None if no match."""
    for skill in get_skill_index():
        if skill.matches(candidate):
            return skill
    return None


def render_skill_block(skill: Skill) -> str:
    """Render a RELEVANT SKILL GUIDANCE block, clipped to MAX_SKILL_CHARS."""
    body = skill.body
    if len(body) > MAX_SKILL_CHARS:
        body = (
            body[:MAX_SKILL_CHARS]
            + f"\n...[TRUNCATED {len(skill.body) - MAX_SKILL_CHARS} CHARS]"
        )
    header = (
        f"### RELEVANT SKILL GUIDANCE — `{skill.name}` (v{skill.version})\n"
        f"{skill.description}\n\n"
    )
    return header + body


def match_and_render(candidate: PrimaryFinding) -> str | None:
    """Convenience helper — match and render in one call.

    Returns None if no skill matches. The caller is expected to swallow
    exceptions from this helper (loader must never crash the verifier).
    """
    skill = index_match(candidate)
    return render_skill_block(skill) if skill else None


__all__ = [
    "SKILLS_DIR",
    "MAX_SKILL_CHARS",
    "Skill",
    "get_skill_index",
    "index_match",
    "render_skill_block",
    "match_and_render",
]
