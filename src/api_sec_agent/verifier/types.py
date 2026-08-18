"""Verifier shared types."""

from typing import Literal

from src.api_sec_agent.models import PrimaryFinding

Verdict = Literal["confirmed", "rejected", "inconclusive"]

DEFAULT_MAX_TURNS = 8
DEFAULT_DEADLINE_SECONDS = 180.0