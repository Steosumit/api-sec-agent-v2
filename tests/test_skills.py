"""Tests for the verifier skill loader (src/api_sec_agent/verifier/skills.py)."""

from pathlib import Path
from unittest.mock import patch

import pytest

from src.api_sec_agent.models import PrimaryFinding
from src.api_sec_agent.verifier.skills import (
    MAX_SKILL_CHARS,
    Skill,
    _parse_one,
    get_skill_index,
    index_match,
    match_and_render,
    render_skill_block,
)


@pytest.fixture(autouse=True)
def _clear_cache():
    get_skill_index.cache_clear()
    yield
    get_skill_index.cache_clear()


def _finding(**overrides):
    base = dict(
        type="information_disclosure",
        severity="medium",
        description="desc",
        owasp_category="",
        url="https://api.target/x",
    )
    base.update(overrides)
    return PrimaryFinding(**base)


class TestIndex:
    def test_loads_all_four_skills(self):
        idx = get_skill_index()
        names = {s.name for s in idx}
        assert {"idor", "business-logic", "path-traversal", "ssrf"} <= names

    def test_index_is_tuple_sorted_by_filename(self):
        idx = get_skill_index()
        assert isinstance(idx, tuple)
        filenames = [s.source_path.name for s in idx]
        assert filenames == sorted(filenames)

    def test_skill_has_required_fields(self):
        for skill in get_skill_index():
            assert isinstance(skill, Skill)
            assert skill.name
            assert skill.version
            assert skill.body
            assert skill.source_path.exists()


class TestParse:
    def test_missing_frontmatter_raises(self, tmp_path):
        bad = tmp_path / "bad.md"
        bad.write_text("no frontmatter here")
        with pytest.raises(ValueError, match="missing YAML frontmatter"):
            _parse_one(bad)

    def test_unterminated_frontmatter_raises(self, tmp_path):
        bad = tmp_path / "bad.md"
        bad.write_text("---\nname: x\nno closing")
        with pytest.raises(ValueError, match="unterminated YAML frontmatter"):
            _parse_one(bad)

    def test_missing_name_falls_back_to_stem(self, tmp_path):
        f = tmp_path / "fallback.md"
        f.write_text("---\nversion: 1.0.0\n---\n# Body\n")
        skill = _parse_one(f)
        assert skill.name == "fallback"


class TestMatch:
    def test_bola_candidate_matches_idor_skill(self):
        cand = _finding(
            type="broken_object_level_authorization",
            owasp_category="API1:2023 - Broken Object Level Authorization",
            url="https://api.target/users/2",
        )
        assert index_match(cand).name == "idor"

    def test_ssrf_candidate_matches_ssrf_skill(self):
        cand = _finding(
            type="server_side_request_forgery",
            owasp_category="API7:2023 - Server Side Request Forgery",
            url="https://api.target/api/hook?webhook=http://169.254.169.254/",
        )
        assert index_match(cand).name == "ssrf"

    def test_url_pattern_trigger_matches(self):
        cand = _finding(
            type="injection",
            owasp_category="API8:2023 - Security Misconfiguration",
            url="https://api.target/load?file=foo",
        )
        assert index_match(cand).name == "path-traversal"

    def test_unmatched_candidate_returns_none(self):
        cand = _finding(
            type="FINDING_NOT_SURE",
            owasp_category="CATEGORY_NOT_SURE",
            url="https://api.target/x",
        )
        assert index_match(cand) is None

    def test_first_match_wins_by_filename(self):
        # Both idor and business-logic declare information_disclosure; idor sorts first.
        cand = _finding(
            type="information_disclosure",
            url="https://api.target/users/1",
        )
        assert index_match(cand).name == "idor"


class TestRender:
    def test_render_includes_header_and_body(self):
        skill = get_skill_index()[0]
        block = render_skill_block(skill)
        assert "### RELEVANT SKILL GUIDANCE" in block
        assert f"`{skill.name}`" in block
        assert skill.version in block
        assert skill.description in block

    def test_render_clips_long_bodies(self):
        # Find the longest skill and render it — must be <= MAX_SKILL_CHARS + header overhead
        idx = get_skill_index()
        for skill in idx:
            block = render_skill_block(skill)
            # Header is at most ~200 chars; body clipped to MAX_SKILL_CHARS
            assert len(block) < MAX_SKILL_CHARS + 200
            if len(skill.body) > MAX_SKILL_CHARS:
                assert "TRUNCATED" in block

    def test_match_and_render_returns_none_when_no_match(self):
        cand = _finding(type="FINDING_NOT_SURE", owasp_category="CATEGORY_NOT_SURE")
        assert match_and_render(cand) is None

    def test_match_and_render_returns_block_when_match(self):
        cand = _finding(
            type="broken_object_level_authorization",
            owasp_category="API1:2023 - Broken Object Level Authorization",
            url="https://api.target/users/1",
        )
        block = match_and_render(cand)
        assert block is not None
        assert "### RELEVANT SKILL GUIDANCE" in block


class TestRegexTrigger:
    def test_url_pattern_regex_is_applied(self):
        # ssrf declares url_pattern "(url|uri|endpoint|...)=\S+://"
        cand = _finding(
            type="FINDING_NOT_SURE",
            owasp_category="CATEGORY_NOT_SURE",
            url="https://api.target/api?endpoint=http://internal/x",
        )
        assert index_match(cand).name == "ssrf"

    def test_url_pattern_no_match_returns_none(self):
        cand = _finding(
            type="FINDING_NOT_SURE",
            owasp_category="CATEGORY_NOT_SURE",
            url="https://api.target/api/load?foo=bar",
        )
        # path-traversal url_pattern requires (file|path|...)=\w+
        assert index_match(cand) is None
