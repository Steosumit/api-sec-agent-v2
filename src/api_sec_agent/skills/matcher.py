"""Skill matcher — maps a PrimaryFinding to the relevant Skill list.

This module is the SOLE consumer of skill-matching logic during a verification.
The matching is strictly static: it inspects only the candidate's metadata
(``type``, ``url``, ``owasp_category``, ``description``) against the YAML-declared
triggers. Tool args and tool observations never reach this module.

Match precedence (deduped by ``Skill.id``, preserving the order in which skills
were declared in the directory):

1. ``triggers.finding_types`` — strongest signal. ``candidate.type`` appears in
   the list.
2. ``triggers.url_patterns`` — ``candidate.url`` matches any pattern (compiled
   from the YAML string; supports ``*`` as ``[^/]*`` and ``\\d`` for digit).
3. ``triggers.keywords`` — last-resort substring match in
   ``candidate.url`` + ``candidate.description``.
4. ``triggers.owasp_categories`` — direct ``candidate.owasp_category`` membership.

A skill hits if any criterion matches; matches are deduped but the first criterion
to fire determines nothing else (no ranking among matched skills).
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING

from src.api_sec_agent.skills.index import Skill

if TYPE_CHECKING:
    from src.api_sec_agent.models import PrimaryFinding

logger = logging.getLogger(__name__)


def _compile_url_pattern(pattern: str) -> re.Pattern[str]:
    """Compile a YAML-declared url_pattern.

    ``*`` matches any non-slash run; everything else is regex verbatim. The
    pattern is anchored with ``.*`` on both sides so partial-path matches are
    allowed (``*/users/\\d+`` matches ``http://x/users/42``).
    """
    body = re.escape(pattern).replace(r"\*", r"[^/]*")
    return re.compile(body)


def _url_matches_any(url: str, patterns: list[str]) -> bool:
    if not url or not patterns:
        return False
    for pat in patterns:
        try:
            if _compile_url_pattern(pat).search(url):
                return True
        except re.error as e:
            logger.warning("Skipping invalid url_pattern %r: %s", pat, e)
    return False


def _kw_matches_any(text: str, keywords: list) -> bool:
    if not text or not keywords:
        return False
    blob = text.lower()
    for kw in keywords:
        if not isinstance(kw, str):
            continue
        if kw.lower() in blob:
            return True
    return False


def _owasp_matches_any(owasp: str, categories: list[str]) -> bool:
    if not owasp or not categories:
        return False
    return owasp in categories


def match_for_finding(
    candidate: "PrimaryFinding",
    skills: list[Skill],
) -> list[Skill]:
    """Static trigger matching on the candidate's metadata only.

    Args:
        candidate: The PrimaryFinding being verified.
        skills: The full list of Skills to test against (typically
            ``SkillIndex.all()``).

    Returns:
        A deduped list of matched Skills, in declaration order.
    """
    return [skill for skill, _trigger in match_for_finding_detailed(candidate, skills)]


def match_for_finding_detailed(
    candidate: "PrimaryFinding",
    skills: list[Skill],
) -> list[tuple[Skill, str]]:
    """Like :func:`match_for_finding`, but also reports which trigger fired.

    Returns:
        A deduped list of ``(Skill, trigger_type)`` tuples in declaration
        order. ``trigger_type`` is the first criterion that fired:
        ``finding_types`` | ``url_patterns`` | ``owasp_categories`` | ``keywords``.
    """
    matched: list[tuple[Skill, str]] = []
    seen: set[str] = set()

    for skill in skills:
        triggers = skill.triggers or {}
        if skill.id in seen:
            continue

        trigger_type = ""

        finding_types = triggers.get("finding_types") or []
        if candidate.type in finding_types:
            trigger_type = "finding_types"

        if not trigger_type:
            url_patterns = triggers.get("url_patterns") or []
            if _url_matches_any(candidate.url or "", url_patterns):
                trigger_type = "url_patterns"

        if not trigger_type:
            owasp_cats = triggers.get("owasp_categories") or []
            if _owasp_matches_any(candidate.owasp_category or "", owasp_cats):
                trigger_type = "owasp_categories"

        if not trigger_type:
            keywords = triggers.get("keywords") or []
            blob = f"{candidate.url or ''} {candidate.description or ''}"
            if _kw_matches_any(blob, keywords):
                trigger_type = "keywords"

        if trigger_type:
            seen.add(skill.id)
            matched.append((skill, trigger_type))
            logger.debug(
                "Skill %s matched candidate %s: trigger=%s url=%s",
                skill.id,
                candidate.id,
                trigger_type,
                candidate.url,
            )

    return matched
