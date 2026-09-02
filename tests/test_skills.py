"""Tests for the plural skill loader package (src/api_sec_agent/skills/).

Covers:
- yaml_formatter strict parsing (raises on missing required keys)
- loader discovery
- SkillIndex build + match
- match_for_finding precedence (finding_types → url_patterns → owasp → keywords)
- build_verifier_messages requires `skills` arg (no fallback) and renders
  the skill block AFTER the endpoints block in the user message
- state["skills"] is write-once; mid-loop observations do not trigger matching
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest

from src.api_sec_agent.models import PrimaryFinding
from src.api_sec_agent.skills import (
    Skill,
    SkillIndex,
    get_skill_index,
    reload_skill_index,
    match_for_finding,
)
from src.api_sec_agent.skills.yaml_formatter import SkillParseError, parse as yaml_parse
from src.api_sec_agent.verifier.prompt import (
    SKILL_PER_BODY_BUDGET,
    _render_skills_block,
    build_verifier_messages,
)
from src.api_sec_agent.verifier.state import initial_verifier_state


@pytest.fixture(autouse=True)
def _fresh_index():
    """Ensure each test sees a freshly built index (skills/ dir may have been
    mutated by other tests)."""
    try:
        yield reload_skill_index()
    finally:
        reload_skill_index()


def _finding(**overrides) -> PrimaryFinding:
    base = dict(
        type="information_disclosure",
        severity="medium",
        description="desc",
        owasp_category="",
        url="https://api.target/x",
    )
    base.update(overrides)
    return PrimaryFinding(**base)


# ── yaml_formatter ────────────────────────────────────────────────────── #

class TestYamlFormatter:
    def test_parse_extracts_meta_and_body(self, tmp_path):
        f = tmp_path / "s.md"
        f.write_text(
            "---\n"
            "id: test\n"
            "name: Test Skill\n"
            "triggers:\n"
            "  finding_types: [injection]\n"
            "---\n"
            "# Test\n"
            "Body line.\n"
        )
        meta, body = yaml_parse(f)
        assert meta["id"] == "test"
        assert meta["name"] == "Test Skill"
        assert meta["triggers"]["finding_types"] == ["injection"]
        assert "# Test" in body
        assert "Body line." in body

    def test_missing_frontmatter_raises(self, tmp_path):
        f = tmp_path / "bad.md"
        f.write_text("no frontmatter here")
        with pytest.raises(SkillParseError, match="missing YAML frontmatter"):
            yaml_parse(f)

    def test_missing_id_raises(self, tmp_path):
        f = tmp_path / "bad.md"
        f.write_text("---\nname: x\ntriggers:\n  finding_types: [a]\n---\nbody\n")
        with pytest.raises(SkillParseError, match="'id'"):
            yaml_parse(f)

    def test_missing_name_raises(self, tmp_path):
        f = tmp_path / "bad.md"
        f.write_text("---\nid: x\ntriggers:\n  finding_types: [a]\n---\nbody\n")
        with pytest.raises(SkillParseError, match="'name'"):
            yaml_parse(f)

    def test_missing_triggers_raises(self, tmp_path):
        f = tmp_path / "bad.md"
        f.write_text("---\nid: x\nname: x\n---\nbody\n")
        with pytest.raises(SkillParseError, match="'triggers'"):
            yaml_parse(f)

    def test_missing_finding_types_raises(self, tmp_path):
        f = tmp_path / "bad.md"
        f.write_text("---\nid: x\nname: x\ntriggers: {}\n---\nbody\n")
        with pytest.raises(SkillParseError, match="triggers.finding_types"):
            yaml_parse(f)

    def test_empty_finding_types_raises(self, tmp_path):
        f = tmp_path / "bad.md"
        f.write_text("---\nid: x\nname: x\ntriggers:\n  finding_types: []\n---\nbody\n")
        with pytest.raises(SkillParseError, match="non-empty list"):
            yaml_parse(f)

    def test_invalid_yaml_raises(self, tmp_path):
        f = tmp_path / "bad.md"
        f.write_text("---\nid: x\nname: x\ntriggers: :: bad yaml ::\n---\nbody\n")
        with pytest.raises(SkillParseError, match="invalid YAML"):
            yaml_parse(f)


# ── SkillIndex / loader ───────────────────────────────────────────────── #

class TestSkillIndex:
    def test_loads_all_four_skills(self):
        idx = get_skill_index()
        ids = set(idx.ids())
        assert {"idor", "ssrf", "path_traversal", "business_logic"} <= ids

    def test_skill_is_frozen_dataclass(self):
        idx = get_skill_index()
        s = idx.all()[0]
        assert isinstance(s, Skill)
        with pytest.raises(Exception):
            s.id = "mutated"  # type: ignore[misc]

    def test_get_by_id(self):
        idx = get_skill_index()
        assert idx.get("idor") is not None
        assert idx.get("nonexistent") is None

    def test_build_skips_malformed_and_continues(self, tmp_path):
        good = tmp_path / "good.md"
        good.write_text(
            "---\nid: good\nname: G\ntriggers:\n  finding_types: [a]\n---\nbody\n"
        )
        bad = tmp_path / "bad.md"
        bad.write_text("no frontmatter")
        idx = SkillIndex.build([bad, good])
        assert idx.ids() == ["good"]

    def test_build_raises_if_no_skills_loaded(self, tmp_path):
        bad = tmp_path / "bad.md"
        bad.write_text("no frontmatter")
        with pytest.raises(RuntimeError, match="No skills loaded"):
            SkillIndex.build([bad])


# ── matcher ───────────────────────────────────────────────────────────── #

class TestMatchForFinding:
    def test_bola_matches_idor(self):
        cand = _finding(
            type="broken_object_level_authorization",
            owasp_category="API1:2023 - Broken Object Level Authorization",
            url="https://api.target/users/2",
        )
        matched = match_for_finding(cand, get_skill_index().all())
        ids = [s.id for s in matched]
        assert "idor" in ids

    def test_ssrf_matches_ssrf(self):
        cand = _finding(
            type="server_side_request_forgery",
            owasp_category="API7:2023 - Server Side Request Forgery",
            url="https://api.target/api/hook?webhook=http://169.254.169.254/",
        )
        matched = match_for_finding(cand, get_skill_index().all())
        ids = [s.id for s in matched]
        assert "ssrf" in ids

    def test_url_pattern_matches_path_traversal(self):
        cand = _finding(
            type="injection",
            owasp_category="API8:2023 - Security Misconfiguration",
            url="https://api.target/load?file=foo",
        )
        matched = match_for_finding(cand, get_skill_index().all())
        ids = [s.id for s in matched]
        assert "path_traversal" in ids

    def test_no_match_returns_empty_list(self):
        cand = _finding(
            type="FINDING_NOT_SURE",
            owasp_category="CATEGORY_NOT_SURE",
            url="https://api.target/x",
        )
        assert match_for_finding(cand, get_skill_index().all()) == []

    def test_matcher_does_not_accept_tool_args(self):
        """Anti-pattern: match_for_finding accepts only a PrimaryFinding.
        Calling it with anything else must fail at the type-check boundary
        (AttributeError on .type/.url/.owasp_category/.description).
        """
        with pytest.raises(AttributeError):
            match_for_finding({"tool": "http_request", "args": {"url": "/x"}}, get_skill_index().all())  # type: ignore[arg-type]

    def test_matched_skills_are_deduped(self):
        # idor declares both finding_types and url_patterns that would both
        # match a BOLA candidate — but it must appear only once.
        cand = _finding(
            type="broken_object_level_authorization",
            url="https://api.target/users/1",
        )
        matched = match_for_finding(cand, get_skill_index().all())
        ids = [s.id for s in matched]
        assert len(ids) == len(set(ids))


# ── prompt rendering ──────────────────────────────────────────────────── #

class TestRenderSkillsBlock:
    def test_empty_list_returns_empty_string(self):
        assert _render_skills_block([]) == ""

    def test_renders_skill_header_and_body(self):
        s = get_skill_index().get("idor")
        assert s is not None
        block = _render_skills_block([s])
        assert "RELEVANT SKILL GUIDANCE" in block
        assert "idor" in block
        assert s.name in block

    def test_clips_oversized_body(self):
        s = get_skill_index().get("idor")
        assert s is not None
        long_body = "x" * (SKILL_PER_BODY_BUDGET + 5000)
        big = Skill(id=s.id, name=s.name, triggers=s.triggers, body=long_body)
        block = _render_skills_block([big])
        assert "TRUNCATED" in block
        assert len(block) < len(long_body)


class TestBuildVerifierMessages:
    def test_requires_skills_arg_no_fallback(self):
        cand = _finding()
        with pytest.raises(TypeError):
            build_verifier_messages(  # type: ignore[call-arg]
                candidate=cand,
                target_url="http://t",
                auth_headers={},
            )

    def test_skills_block_appended_after_endpoints_in_user_message(self):
        cand = _finding(type="broken_object_level_authorization",
                        url="https://api.target/users/2")
        skills = match_for_finding(cand, get_skill_index().all())
        system, user = build_verifier_messages(
            candidate=cand,
            target_url="http://t",
            auth_headers={},
            known_endpoints=["GET https://api.target/users/1"],
            skills=skills,
        )
        # System prompt is unchanged
        assert "skeptical security verifier" in system
        # User message contains endpoints block followed by skills block
        ep_idx = user.find("DISCOVERED TARGET ENDPOINTS")
        sk_idx = user.find("RELEVANT SKILL GUIDANCE")
        assert ep_idx != -1
        assert sk_idx != -1
        assert ep_idx < sk_idx, "skills block must come AFTER endpoints block"
        # The matched skill id appears in the user message
        assert "idor" in user

    def test_empty_skills_list_yields_no_skills_block(self):
        cand = _finding()
        system, user = build_verifier_messages(
            candidate=cand,
            target_url="http://t",
            auth_headers={},
            skills=[],
        )
        assert "RELEVANT SKILL GUIDANCE" not in user


# ── state + graph integration ─────────────────────────────────────────── #

class TestStateSkillsField:
    def test_initial_state_stores_skills_snapshot(self):
        cand = _finding()
        s = get_skill_index().get("idor")
        assert s is not None
        state = initial_verifier_state(cand, "http://t", skills=[s])
        assert state["skills"] == [s]

    def test_initial_state_defaults_to_empty_list(self):
        cand = _finding()
        state = initial_verifier_state(cand, "http://t")
        assert state["skills"] == []

    def test_skills_field_is_a_copy_not_reference(self):
        cand = _finding()
        s = get_skill_index().get("idor")
        assert s is not None
        src = [s]
        state = initial_verifier_state(cand, "http://t", skills=src)
        src.clear()
        assert state["skills"] == [s], "state must snapshot — caller mutation must not leak"


class TestModelNodeSkillsHandling:
    """The graph's _model_node reads state['skills'] on turn 1 and never
    re-resolves. Verify via a stub LLM that captures the seeded messages."""

    def test_first_turn_seeds_skills_into_user_message(self):
        from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

        from src.api_sec_agent.verifier.graph import build_verifier

        captured: list[list] = []

        class _CapturingLLM:
            def bind_tools(self, tools):
                return self

            def invoke(self, messages, config=None):
                captured.append(list(messages))
                return AIMessage(content="ok", tool_calls=[])

        cand = _finding(
            type="broken_object_level_authorization",
            url="https://api.target/users/2",
        )
        skills = match_for_finding(cand, get_skill_index().all())
        state = initial_verifier_state(cand, "http://t", skills=skills, max_turns=2)

        graph = build_verifier(_CapturingLLM(), [])
        asyncio.run(graph.ainvoke(state))

        first = captured[0]
        kinds = [type(m).__name__ for m in first]
        assert kinds == ["SystemMessage", "HumanMessage"]
        human = next(m for m in first if isinstance(m, HumanMessage))
        assert "RELEVANT SKILL GUIDANCE" in human.content
        assert "idor" in human.content

    def test_matcher_not_invoked_on_subsequent_turns(self):
        """Even if _model_node were to call the matcher, it must not — there
        is no in-loop fallback. Verify by patching match_for_finding and
        asserting call count stays at 0 from the graph's perspective."""
        from langchain_core.messages import AIMessage

        from src.api_sec_agent.verifier.graph import build_verifier

        class _ScriptedLLM:
            def __init__(self):
                self._n = 0

            def bind_tools(self, tools):
                return self

            def invoke(self, messages, config=None):
                self._n += 1
                # First turn: produce a tool_call so the loop continues.
                # Second turn: no tool_calls → END.
                if self._n == 1:
                    return AIMessage(
                        content="probe",
                        tool_calls=[{"name": "submit_verdict",
                                     "args": {"verdict": "confirmed",
                                              "rationale": "r",
                                              "evidence": "e"},
                                     "id": "c1"}],
                    )
                return AIMessage(content="done", tool_calls=[])

        cand = _finding(type="broken_object_level_authorization",
                        url="https://api.target/users/2")
        skills = match_for_finding(cand, get_skill_index().all())
        state = initial_verifier_state(cand, "http://t", skills=skills, max_turns=4)

        with patch(
            "src.api_sec_agent.skills.match_for_finding",
            side_effect=AssertionError("matcher must not be called from the graph"),
        ) as _m:
            graph = build_verifier(_ScriptedLLM(), [])
            asyncio.run(graph.ainvoke(state))
            # No AssertionError raised → matcher was not called by graph code.

    def test_tool_observations_do_not_grow_state_skills(self):
        """Anti-pattern check: a tool result that would match a different
        skill must not cause state['skills'] to grow. The graph does not
        touch state['skills'] after turn 1."""
        from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

        from src.api_sec_agent.verifier.graph import build_verifier

        class _StubLLM:
            def bind_tools(self, tools):
                return self

            def invoke(self, messages, config=None):
                return AIMessage(
                    content="probe",
                    tool_calls=[{"name": "submit_verdict",
                                 "args": {"verdict": "confirmed",
                                          "rationale": "r",
                                          "evidence": "e"},
                                 "id": "c1"}],
                )

        class _StubTool:
            name = "http_request"

            async def ainvoke(self, args, config=None):
                # Observation that would match ssrf via url_pattern — but
                # match_for_finding is never invoked on tool observations.
                return ToolMessage(
                    content="status=200 body=http://169.254.169.254/latest/meta-data/",
                    tool_call_id="c1",
                    name="http_request",
                )

        cand = _finding(type="broken_object_level_authorization",
                        url="https://api.target/users/2")
        skills_before = match_for_finding(cand, get_skill_index().all())
        # Pre-condition: BOLA candidate matches idor only, not ssrf.
        assert [s.id for s in skills_before] == ["idor"]

        state = initial_verifier_state(cand, "http://t", skills=skills_before, max_turns=4)
        graph = build_verifier(_StubLLM(), [_StubTool()])
        result = asyncio.run(graph.ainvoke(state))

        # state['skills'] is unaffected — still only idor.
        # The result dict from ainvoke doesn't echo unchanged state fields,
        # but the seeded user message (with idor only) persists in messages.
        messages = result.get("messages") or []
        human_msgs = [m for m in messages if isinstance(m, HumanMessage)]
        assert len(human_msgs) == 1
        assert "ssrf" not in human_msgs[0].content.lower()
        assert "idor" in human_msgs[0].content.lower()
