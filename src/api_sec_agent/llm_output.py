"""Tolerant parsing and recovery of LLM structured output.

Implements the "prompted-text contract" pattern: the model is not constrained
by provider-native structured output, so we assume it will malform the JSON
contract. Parsing is forgiving, recovery is schema-driven, and unknown enum
values are coerced rather than raising.

Nothing in this module raises on malformed input — callers receive a
:class:`ParseResult` describing what survived.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from src.api_sec_agent.models import (
    PRIMARY_FINDING_TYPES,
    PRIMARY_OWASP_CATEGORIES,
    EndpointRegistry,
    PrimaryFinding,
    SequencingOutput,
    StepEvalResult,
    VerifierVerdict,
)

logger = logging.getLogger(__name__)

_FINDING_TYPES = set(PRIMARY_FINDING_TYPES.__args__)
_OWASP_CATEGORIES = set(PRIMARY_OWASP_CATEGORIES.__args__)
_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_NONE_TYPES = {"FINDING_NONE_NOT_VULNERABLE", "none", "NONE", "NONE_FINDING", "FINDING_NONE"}
_SURE_TYPES = {"FINDING_NOT_SURE", "CATEGORY_NOT_SURE", "not_sure", "NOT_SURE"}

# Canonical owasp_category values (the pydantic Literal).
_OWASP_BY_CODE = {
    "API1": "API1:2023 - Broken Object Level Authorization",
    "API2": "API2:2023 - Broken Authentication",
    "API3": "API3:2023 - Broken Object Property Level Authorization",
    "API4": "API4:2023 - Unrestricted Resource Consumption",
    "API5": "API5:2023 - Broken Function Level Authorization",
    "API6": "API6:2023 - Unrestricted Access to Sensitive Business Flows",
    "API7": "API7:2023 - Server Side Request Forgery",
    "API8": "API8:2023 - Security Misconfiguration",
    "API9": "API9:2023 - Improper Inventory Management",
    "API10": "API10:2023 - Unsafe Consumption of APIs",
}

# Loose textual categories the model actually emits, mapped to canonical OWASP values.
_OWASP_ALIASES = {
    "injection": _OWASP_BY_CODE["API3"],
    "sql_injection": _OWASP_BY_CODE["API3"],
    "sql injection": _OWASP_BY_CODE["API3"],
    "nosql_injection": _OWASP_BY_CODE["API3"],
    "information_disclosure": _OWASP_BY_CODE["API9"],
    "information disclosure": _OWASP_BY_CODE["API9"],
    "excessive_data_exposure": _OWASP_BY_CODE["API9"],
    "security_misconfiguration": _OWASP_BY_CODE["API8"],
    "security misconfiguration": _OWASP_BY_CODE["API8"],
    "security_header": _OWASP_BY_CODE["API8"],
    "missing_security_headers": _OWASP_BY_CODE["API8"],
    "broken_object_level_authorization": _OWASP_BY_CODE["API1"],
    "bola": _OWASP_BY_CODE["API1"],
    "broken_authentication": _OWASP_BY_CODE["API2"],
    "broken_function_level_authorization": _OWASP_BY_CODE["API5"],
    "mass_assignment": _OWASP_BY_CODE["API3"],
    "missing_rate_limiting": _OWASP_BY_CODE["API4"],
    "unrestricted_resource_consumption": _OWASP_BY_CODE["API4"],
    "improper_assets_management": _OWASP_BY_CODE["API9"],
    "server_side_request_forgery": _OWASP_BY_CODE["API7"],
    "ssrf": _OWASP_BY_CODE["API7"],
}

# When owasp_category is unresolvable, derive it from the finding type.
_TYPE_TO_OWASP = {
    "information_disclosure": _OWASP_BY_CODE["API9"],
    "broken_object_level_authorization": _OWASP_BY_CODE["API1"],
    "broken_authentication": _OWASP_BY_CODE["API2"],
    "broken_function_level_authorization": _OWASP_BY_CODE["API5"],
    "mass_assignment": _OWASP_BY_CODE["API3"],
    "security_misconfiguration": _OWASP_BY_CODE["API8"],
    "excessive_data_exposure": _OWASP_BY_CODE["API9"],
    "missing_rate_limiting": _OWASP_BY_CODE["API4"],
    "improper_assets_management": _OWASP_BY_CODE["API9"],
    "server_side_request_forgery": _OWASP_BY_CODE["API7"],
    "injection": _OWASP_BY_CODE["API3"],
}

_TYPE_ALIASES = {
    "input_validation": "FINDING_NONE_NOT_VULNERABLE",
    "FINDING_INPUT_VALIDATION": "FINDING_NONE_NOT_VULNERABLE",
    "NONE_FINDING": "FINDING_NONE_NOT_VULNERABLE",
    "FINDING_NONE": "FINDING_NONE_NOT_VULNERABLE",
    "none": "FINDING_NONE_NOT_VULNERABLE",
    "not_sure": "FINDING_NOT_SURE",
    "not-sure": "FINDING_NOT_SURE",
}


@dataclass
class ParseResult:
    ok: bool
    value: Any = None
    raw: str = ""
    warnings: list[str] = field(default_factory=list)
    salvaged: bool = False

    def __bool__(self) -> bool:
        return self.ok


def _normalize_enum_key(value: str) -> str:
    return re.sub(r"[\s\-/]+", "_", value.strip()).upper()


def _coerce_owasp(value: Any, finding_type: str | None = None) -> str:
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if not value:
        return ""
    if value in _OWASP_CATEGORIES:
        return value

    key = _normalize_enum_key(value)
    if key in _OWASP_BY_CODE:
        return _OWASP_BY_CODE[key]

    lower = value.lower().strip()
    if lower in _OWASP_ALIASES:
        return _OWASP_ALIASES[lower]

    if finding_type in _TYPE_TO_OWASP:
        return _TYPE_TO_OWASP[finding_type]

    if finding_type in _NONE_TYPES or not finding_type:
        return "CATEGORY_NONE_NOT_VULNERABLE"

    # A real detection whose category we cannot resolve — preserve it.
    return "CATEGORY_NOT_SURE"


def _coerce_type(value: Any) -> str:
    if not isinstance(value, str):
        return "FINDING_NOT_SURE"
    value = value.strip()
    if value in _FINDING_TYPES:
        return value
    key = value.lower().strip()
    if key in _TYPE_ALIASES:
        return _TYPE_ALIASES[key]
    # Fall back to the loose-but-plausible model values we have seen.
    return value if value in _FINDING_TYPES else "FINDING_NOT_SURE"


def _coerce_severity(value: Any) -> str:
    if not isinstance(value, str):
        return "info"
    sev = value.strip().lower()
    return sev if sev in _SEVERITIES else "info"


def normalize_observation(obs: dict[str, Any]) -> dict[str, Any]:
    """Coerce a single observation dict to schema-safe values without raising."""
    obs = dict(obs)
    finding_type = _coerce_type(obs.get("type"))
    obs["type"] = finding_type
    obs["severity"] = _coerce_severity(obs.get("severity"))
    obs["owasp_category"] = _coerce_owasp(obs.get("owasp_category"), finding_type)
    for key in ("description", "evidence"):
        if not isinstance(obs.get(key), str):
            obs[key] = str(obs.get(key) or "")
    return obs


def extract_json(text: str) -> str:
    """Isolate a JSON object from an LLM response with a tolerance ladder.

    Order: exact strip -> markdown fences -> outermost braces -> trailing
    comma repair -> quote repair -> best regex candidate.
    """
    raw = text.strip()
    if not raw:
        return ""

    candidates: list[str] = []

    if raw.startswith("```"):
        raw = raw.removeprefix("```").removeprefix("json").strip()
        raw = raw.removesuffix("```").strip()
        candidates.append(raw)

    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end != -1 and end > start:
        candidates.append(raw[start:end + 1])

    # Trailing-comma repair on the outermost-brace candidate.
    if candidates:
        repaired = _repair_trailing_commas(candidates[-1])
        candidates.append(repaired)

    # Regex: every brace-balanced-ish object, take the first that parses.
    for match in re.finditer(r"\{.*?\}", raw, re.DOTALL):
        candidates.append(match.group(0))

    for candidate in candidates:
        if _is_valid_json(candidate):
            return candidate
    return candidates[0] if candidates else ""


def _repair_trailing_commas(text: str) -> str:
    return re.sub(r",(\s*[}\]])", r"\1", text)


def _is_valid_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except (json.JSONDecodeError, ValueError):
        return False


def _parse_observations_loose(data: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """Recover observation dicts from a parsed JSON object, however malformed.

    Tries, in order: 'security_observations' list -> dict -> list of single-key
    observation objects -> scan the raw string for observation-looking objects.
    """
    warnings: list[str] = []
    obs_raw = data.get("security_observations")
    observations: list[dict[str, Any]] = []

    if isinstance(obs_raw, list):
        for item in obs_raw:
            if isinstance(item, dict):
                observations.append(normalize_observation(item))
            else:
                warnings.append(f"dropped non-object observation: {item!r}")
        return observations, warnings

    if isinstance(obs_raw, dict):
        warnings.append("security_observations was an object, treated as single observation")
        observations.append(normalize_observation(obs_raw))
        return observations, warnings

    if obs_raw is not None:
        warnings.append(f"security_observations was {type(obs_raw).__name__}, ignored")

    return observations, warnings


def _validate_step_eval(data: dict[str, Any], warnings: list[str]) -> StepEvalResult | None:
    try:
        return StepEvalResult.model_validate(data)
    except ValidationError as e:
        warnings.append(f"StepEvalResult validation failed: {str(e)[:160]}")
        return None


def _normalize_state_changes(state_changes: dict[str, Any]) -> dict[str, str]:
    """Coerce every state_changes value to a string.

    The model occasionally emits booleans/numbers/nested objects for state
    changes (e.g. `"database_populated": true`), which fail `dict[str, str]`
    validation. Scalars become str(), containers are JSON-serialized.
    """
    normalized: dict[str, str] = {}
    for key, value in state_changes.items():
        if isinstance(value, str):
            normalized[key] = value
        elif isinstance(value, (dict, list)):
            try:
                normalized[key] = json.dumps(value)
            except (TypeError, ValueError):
                normalized[key] = str(value)
        else:
            normalized[key] = str(value)
    return normalized


def _scan_raw_observations(raw: str) -> list[dict[str, Any]]:
    """Recover observation objects directly from the raw string.

    Handles the case where the model drops the enclosing object but still emits
    `"security_observations": [...]` or bare observation `{...}` blocks.
    """
    found: list[dict[str, Any]] = []

    # 1. A `"security_observations": [...]` array anywhere in the raw text.
    arr_match = re.search(r'"security_observations"\s*:\s*(\[.*\])', raw, re.DOTALL)
    if arr_match:
        try:
            items = json.loads(_repair_trailing_commas(arr_match.group(1)))
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and "type" in item:
                        found.append(normalize_observation(item))
        except (json.JSONDecodeError, ValueError):
            pass

    # 2. Bare observation-looking objects (have a "type" key).
    for match in re.finditer(r"\{[^{}]*\}", raw, re.DOTALL):
        try:
            item = json.loads(_repair_trailing_commas(match.group(0)))
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(item, dict) and "type" in item and item not in found:
            found.append(normalize_observation(item))
    return found


def parse_step_eval(raw: str) -> ParseResult:
    """Parse a StepEvalResult from raw LLM output, salvaging what it can.

    Valid observations are preserved even if the whole object or individual
    observations fail strict validation.
    """
    if not raw:
        return ParseResult(ok=False, raw=raw, warnings=["empty response"])

    extracted = extract_json(raw)
    warnings: list[str] = []
    observations: list[dict[str, Any]] = []
    data: dict[str, Any] | None = None

    try:
        parsed = json.loads(extracted)
        if isinstance(parsed, dict):
            data = parsed
    except (json.JSONDecodeError, ValueError):
        pass

    if data is not None and isinstance(data.get("state_changes"), dict):
        data["state_changes"] = _normalize_state_changes(data["state_changes"])

    if data is not None:
        observations, obs_warnings = _parse_observations_loose(data)
        warnings.extend(obs_warnings)

    if not observations:
        # The enclosing object was malformed/dropped — recover observations from raw text.
        raw_obs = _scan_raw_observations(raw)
        if raw_obs:
            observations = raw_obs
            warnings.append("observations recovered from raw response text")
            if data is None:
                data = {}

    if data is not None:
        result = _validate_step_eval(data, warnings)
        if result is not None and observations:
            clean = dict(data)
            clean["security_observations"] = observations
            rebuilt = _validate_step_eval(clean, warnings)
            if rebuilt is not None:
                return ParseResult(
                    ok=True, value=rebuilt, raw=raw,
                    warnings=warnings, salvaged=True,
                )
        if result is not None and not observations:
            return ParseResult(ok=True, value=result, raw=raw, warnings=warnings)

    if observations:
        purpose = data.get("purpose_description", "") if data else ""
        state_changes = data.get("state_changes", {}) if data else {}
        if not isinstance(state_changes, dict):
            state_changes = {}
        minimal = StepEvalResult(
            purpose_description=purpose if isinstance(purpose, str) else "",
            state_changes=state_changes,
            security_observations=[PrimaryFinding(**obs) for obs in observations],
        )
        return ParseResult(ok=True, value=minimal, raw=raw, warnings=warnings, salvaged=True)

    if not warnings:
        warnings.append("no parseable JSON object found")
    return ParseResult(ok=False, raw=raw, warnings=warnings)

    if result is not None:
        return ParseResult(ok=True, value=result, raw=raw, warnings=warnings)

    return ParseResult(ok=False, raw=raw, warnings=warnings)


def parse_sequencing(raw: str) -> ParseResult:
    if not raw:
        return ParseResult(ok=False, raw=raw, warnings=["empty response"])
    extracted = extract_json(raw)
    warnings: list[str] = []
    try:
        data = json.loads(extracted)
        result = SequencingOutput.model_validate(data)
    except (json.JSONDecodeError, ValueError, ValidationError) as e:
        warnings.append(f"sequencing parse failed: {str(e)[:160]}")
        return ParseResult(ok=False, raw=raw, warnings=warnings)
    return ParseResult(ok=True, value=result, raw=raw, warnings=warnings)


def parse_endpoint_registry(raw: str) -> ParseResult:
    if not raw:
        return ParseResult(ok=False, raw=raw, warnings=["empty response"])
    extracted = extract_json(raw)
    warnings: list[str] = []
    try:
        data = json.loads(extracted)
        result = EndpointRegistry.model_validate(data)
    except (json.JSONDecodeError, ValueError, ValidationError) as e:
        warnings.append(f"registry parse failed: {str(e)[:160]}")
        return ParseResult(ok=False, raw=raw, warnings=warnings)
    return ParseResult(ok=True, value=result, raw=raw, warnings=warnings)


_VERDICT_ALIASES = {
    "confirmed": "confirmed",
    "confirm": "confirmed",
    "true_positive": "confirmed",
    "true positive": "confirmed",
    "refuted": "refuted",
    "refute": "refuted",
    "false_positive": "refuted",
    "false positive": "refuted",
    "needs_more_evidence": "needs_more_evidence",
    "needs_more_info": "needs_more_evidence",
    "inconclusive": "needs_more_evidence",
}


def _coerce_verdict(value: Any) -> str:
    if not isinstance(value, str):
        return "needs_more_evidence"
    key = value.strip().lower()
    if key in _VERDICT_ALIASES:
        return _VERDICT_ALIASES[key]
    for alias, canonical in _VERDICT_ALIASES.items():
        if alias in key:
            return canonical
    return "needs_more_evidence"


def parse_verification(raw: str) -> ParseResult:
    """Parse a VerifierVerdict from the isolated verifier LLM, salvaging what it can."""
    if not raw:
        return ParseResult(ok=False, raw=raw, warnings=["empty response"])

    extracted = extract_json(raw)
    warnings: list[str] = []

    try:
        data = json.loads(extracted)
    except (json.JSONDecodeError, ValueError):
        warnings.append("verifier output was not valid JSON")
        return ParseResult(ok=False, raw=raw, warnings=warnings)

    if not isinstance(data, dict):
        warnings.append("verifier output was not an object")
        return ParseResult(ok=False, raw=raw, warnings=warnings)

    data = dict(data)
    if "verdict" in data:
        data["verdict"] = _coerce_verdict(data.get("verdict"))
    else:
        # salvage: look for a verdict-like key
        for key in ("verification", "result", "confirmed", "decision"):
            if key in data:
                data["verdict"] = _coerce_verdict(data.get(key))
                warnings.append(f"verdict recovered from key '{key}'")
                break

    try:
        verdict = VerifierVerdict.model_validate(data)
    except ValidationError as e:
        warnings.append(f"verifier verdict validation failed: {str(e)[:160]}")
        # salvage minimal verdict
        verdict = VerifierVerdict(verdict=data.get("verdict", "needs_more_evidence"))
        return ParseResult(ok=True, value=verdict, raw=raw, warnings=warnings, salvaged=True)

    return ParseResult(ok=True, value=verdict, raw=raw, warnings=warnings, salvaged=bool(warnings))
