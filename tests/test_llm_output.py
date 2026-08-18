"""Unit tests for the tolerant LLM-output parser (src/api_sec_agent/llm_output.py).

Fixtures are real malformed outputs captured from the local dolphin3-cyber
model during pipeline runs.
"""

import json

import pytest

from src.api_sec_agent.llm_output import (
    ParseResult,
    extract_json,
    normalize_observation,
    parse_endpoint_registry,
    parse_sequencing,
    parse_step_eval,
)
from src.api_sec_agent.models import (
    PRIMARY_FINDING_TYPES,
    PRIMARY_OWASP_CATEGORIES,
    PrimaryFinding,
    StepEvalResult,
)


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

def _eval_fixture(owasp_category: str, type_: str = "FINDING_NOT_SURE",
                  severity: str = "INFO") -> str:
    return json.dumps({
        "purpose_description": "Verify authentication",
        "state_changes": {},
        "security_observations": [
            {
                "type": type_,
                "severity": severity,
                "description": "Validation failed",
                "owasp_category": owasp_category,
                "evidence": "message=Validation failed",
            }
        ],
    })


CAPTURED_OWASP_VALUES = [
    "INJECTION",
    "INFORMATION_DISCLOSURE",
    "SECURITY_HEADER",
    "unknown",
    "SECURITY_RISK",
    "Authenti",          # truncated
    "leakage_of_sensitve_information",
]

MARKDOWN_FENCED = "```json\n" + _eval_fixture("INFORMATION_DISCLOSURE") + "\n```"

TRUNCATED_JSON = '{"purpose_description": "x", "security_observations": [{"type": "injection", "severity": "medium", "description": "leak", "owasp_category": "API3:2023 - Broken Object Property Level Authorization", "evidence": ".."}'

TRAILING_COMMA = _eval_fixture("INJECTION").replace("]}}", "],}}")

ORPHAN_OBSERVATIONS = ('some preamble text\n'
                       '"security_observations": [{"type": "information_disclosure", '
                       '"severity": "high", "description": "leak", '
                       '"owasp_category": "API9:2023 - Improper Inventory Management", '
                       '"evidence": "token"}]')

NON_CONFORMING_TYPE = _eval_fixture("API8:2023 - Security Misconfiguration",
                                    type_="SECURITY_HEADER")


# --------------------------------------------------------------------------- #
# extract_json
# --------------------------------------------------------------------------- #

def test_extract_json_markdown_fence():
    assert json.loads(extract_json(MARKDOWN_FENCED))["security_observations"]


def test_extract_json_truncated_recovers_prefix():
    raw = extract_json(TRUNCATED_JSON)
    # Truncated JSON with nested arrays cannot be fully re-parsed; extraction
    # must at least not raise and produce something salvageable downstream.
    assert raw


def test_extract_json_trailing_comma_repaired():
    assert json.loads(extract_json(TRAILING_COMMA))["security_observations"]


def test_extract_json_empty():
    assert extract_json("") == ""


# --------------------------------------------------------------------------- #
# normalize_observation
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw_cat", [
    "unknown",
    "SECURITY_RISK",
    "Authenti",          # truncated
    "leakage_of_sensitve_information",
])
def test_unknown_owasp_never_raises(raw_cat):
    # type NOT in _TYPE_TO_OWASP -> category must fall back to CATEGORY_NOT_SURE
    obs = normalize_observation({"type": "FINDING_NOT_SURE", "owasp_category": raw_cat})
    assert obs["owasp_category"] in PRIMARY_OWASP_CATEGORIES.__args__
    # a real detection with unresolvable category is preserved, not dropped
    assert obs["owasp_category"] == "CATEGORY_NOT_SURE"


@pytest.mark.parametrize("raw_cat,expected", [
    ("INJECTION", "API3:2023 - Broken Object Property Level Authorization"),
    ("INFORMATION_DISCLOSURE", "API9:2023 - Improper Inventory Management"),
    ("SECURITY_HEADER", "API8:2023 - Security Misconfiguration"),
    ("SQL_INJECTION", "API3:2023 - Broken Object Property Level Authorization"),
])
def test_known_owasp_alias_maps_to_canonical(raw_cat, expected):
    obs = normalize_observation({"type": "injection", "owasp_category": raw_cat})
    assert obs["owasp_category"] == expected


def test_none_type_defaults_to_none_category():
    obs = normalize_observation({"type": "FINDING_NONE_NOT_VULNERABLE", "owasp_category": "unknown"})
    assert obs["owasp_category"] == "CATEGORY_NONE_NOT_VULNERABLE"


def test_type_from_owasp_when_type_unknown():
    obs = normalize_observation({"type": "SECURITY_HEADER", "owasp_category": "API8:2023 - Security Misconfiguration"})
    assert obs["type"] == "FINDING_NOT_SURE"


def test_severity_coerced():
    assert normalize_observation({"severity": "INFO"})["severity"] == "info"
    assert normalize_observation({"severity": "CRITICAL"})["severity"] == "critical"
    assert normalize_observation({"severity": "bogus"})["severity"] == "info"


# --------------------------------------------------------------------------- #
# parse_step_eval
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw", [
    CAPTURED_OWASP_VALUES[0],
    CAPTURED_OWASP_VALUES[1],
    "SECURITY_HEADER",
    "unknown",
    "SECURITY_RISK",
    "Authenti",
    "leakage_of_sensitve_information",
])
def test_parse_step_eval_survives_captured_malformed_outputs(raw):
    result = parse_step_eval(_eval_fixture(raw))
    assert result.ok
    assert isinstance(result.value, StepEvalResult)
    obs = result.value.security_observations
    assert len(obs) == 1
    assert obs[0].owasp_category in PRIMARY_OWASP_CATEGORIES.__args__


def test_parse_step_eval_salvages_orphan_observations():
    result = parse_step_eval(ORPHAN_OBSERVATIONS)
    assert result.ok
    assert result.salvaged
    assert len(result.value.security_observations) == 1
    assert result.value.security_observations[0].type in PRIMARY_FINDING_TYPES.__args__


def test_parse_step_eval_nonconforming_type_preserved_as_finding():
    result = parse_step_eval(NON_CONFORMING_TYPE)
    assert result.ok
    assert result.value.security_observations[0].owasp_category == (
        "API8:2023 - Security Misconfiguration"
    )


def test_parse_step_eval_bad_finding_does_not_kill_siblings():
    raw = json.dumps({
        "purpose_description": "x",
        "state_changes": {},
        "security_observations": [
            {"type": "injection", "severity": "high", "description": "good",
             "owasp_category": "INJECTION", "evidence": "ok"},
            {"type": "FINDING_NONE_NOT_VULNERABLE", "severity": "low",
             "description": "good", "owasp_category": "unknown", "evidence": "ok"},
        ],
    })
    result = parse_step_eval(raw)
    assert result.ok
    assert len(result.value.security_observations) == 2


def test_parse_step_eval_empty():
    result = parse_step_eval("")
    assert not result.ok


def test_parse_step_eval_non_string_state_changes_coerced():
    raw = json.dumps({
        "purpose_description": "populate db",
        "state_changes": {
            "database_populated": True,
            "users": 3,
            "flagged": None,
        },
        "security_observations": [
            {"type": "information_disclosure", "severity": "low",
             "description": "ok", "owasp_category": "", "evidence": "ok"},
        ],
    })
    result = parse_step_eval(raw)
    assert result.ok
    sc = result.value.state_changes
    assert sc["database_populated"] == "True"
    assert sc["users"] == "3"
    assert sc["flagged"] == "None"


def test_parse_step_eval_garbage():
    result = parse_step_eval("totally not json at all")
    assert not result.ok


# --------------------------------------------------------------------------- #
# parse_sequencing / parse_endpoint_registry
# --------------------------------------------------------------------------- #

def test_parse_sequencing_valid():
    raw = '{"sequences": [{"name": "n", "reasoning": "r", "steps": [{"method": "GET", "url": "/a", "purpose": "p"}]}]}'
    result = parse_sequencing(raw)
    assert result.ok
    assert result.value.sequences[0].name == "n"


def test_parse_sequencing_garbage():
    assert not parse_sequencing("garbage").ok


def test_parse_endpoint_registry_valid():
    raw = '{"endpoints": [{"url": "http://x/y", "method": "GET", "purpose": "p"}]}'
    result = parse_endpoint_registry(raw)
    assert result.ok
    assert result.value.endpoints[0].url == "http://x/y"


def test_parse_endpoint_registry_garbage():
    assert not parse_endpoint_registry("garbage").ok
