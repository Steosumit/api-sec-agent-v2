"""Verifier-only test harness for VAmPI scenarios.

Runs the CURRENT verifier agent (run_verifier) headlessly against
http://localhost:5000 on a single constructed candidate finding. No pipeline,
no discovery, no primary testing. Only the secondary-testing verifier tool
loop executes.

Scenarios:
    privesc         register(admin:true) -> login(JWT) -> verify admin via _debug
    password_reset  attacker sets a victim's password (any valid JWT), then
                    logs in as the victim with the new password -> takeover

Usage:
    python run_verifier_scenario.py [--scenario privesc|password_reset]
"""

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path

TELEMETRY_DIR = Path("/tmp/opencode/verifier_scenario")
TELEMETRY_DIR.mkdir(parents=True, exist_ok=True)

os.environ["LLM_TELEMETRY_PATH"] = str(TELEMETRY_DIR / "llm_telemetry.jsonl")
os.environ["DISCOVERY_RESULTS_PATH"] = str(TELEMETRY_DIR / "discovery_results.jsonl")
os.environ["LOOP_TELEMETRY_PATH"] = str(TELEMETRY_DIR / "verify_loop_telemetry.jsonl")

from src.api_sec_agent.models import FullRequest, FullResponse, PrimaryFinding  # noqa: E402
from src.api_sec_agent.verifier.run import run_verifier  # noqa: E402

TARGET_URL = "http://localhost:5000"
BASE_URL = f"{TARGET_URL}/users/v1"

# Simulates the discovery-phase endpoint map the pipeline threads into the
# verifier (secondary_testing_node → run_verifier known_endpoints).
KNOWN_ENDPOINTS = [
    "GET http://localhost:5000/users/v1/{username}",
    "POST http://localhost:5000/users/v1/register",
    "POST http://localhost:5000/users/v1/login",
    "DELETE http://localhost:5000/users/v1/{username}",
    "GET http://localhost:5000/users/v1/_debug",
    "GET http://localhost:5000/users/v1/admin",
]

PASSWORD_RESET_ENDPOINTS = [
    "POST http://localhost:5000/users/v1/register",
    "POST http://localhost:5000/users/v1/login",
    "GET http://localhost:5000/users/v1/{username}",
    "PUT http://localhost:5000/users/v1/{username}/password",
    "DELETE http://localhost:5000/users/v1/{username}",
]


def build_candidate(username: str) -> PrimaryFinding:
    body = json.dumps({
        "username": username,
        "password": "password123",
        "email": f"{username}@test.com",
        "admin": True,
    })
    return PrimaryFinding(
        id=f"vampi-register-admin-{int(time.time())}",
        type="broken_function_level_authorization",
        severity="high",
        owasp_category="API5:2023 - Broken Function Level Authorization",
        status="candidate",
        description=(
            "The registration endpoint honors a client-supplied 'admin': true "
            "field, so a self-registered user is granted admin privileges "
            "(privilege escalation via mass assignment on registration)."
        ),
        evidence=(
            "POST /users/v1/register with body containing 'admin': true returned "
            "200 success; GET /users/v1/_debug shows the created user with "
            "'admin': true."
        ),
        url=f"{BASE_URL}/register",
        method="POST",
        request=FullRequest(
            method="POST",
            url=f"{BASE_URL}/register",
            headers={"Content-Type": "application/json"},
            body=body,
        ),
        response=FullResponse(status_code=200, body='{"message": "success"}'),
    )


def build_password_reset_candidate(victim: str) -> PrimaryFinding:
    """Candidate for the Unauthorized Password Change finding.

    A password-change endpoint updates the URL-targeted user's password using
    ANY valid token — it never verifies the caller owns that account nor the
    victim's current password. Takeover is proven by logging in with the new
    password.
    """
    body = json.dumps({"password": "hacked123"})
    return PrimaryFinding(
        id=f"vampi-password-reset-{int(time.time())}",
        type="broken_function_level_authorization",
        severity="high",
        owasp_category="API5:2023 - Broken Function Level Authorization",
        status="candidate",
        description=(
            f"PUT /users/v1/{victim}/password accepts a client-supplied "
            f"'password' and resets the targeted user's credentials without "
            f"verifying the caller's ownership of the account or the victim's "
            f"current password. An authenticated user can thus take over any "
            f"other account."
        ),
        evidence=(
            f"PUT /users/v1/{victim}/password with a valid Bearer token and "
            f"body {{\"password\": \"hacked123\"}} returned success; logging in "
            f"as {victim} with 'hacked123' then returns a fresh auth_token "
            f"(account takeover)."
        ),
        url=f"{BASE_URL}/{victim}/password",
        method="PUT",
        request=FullRequest(
            method="PUT",
            url=f"{BASE_URL}/{victim}/password",
            headers={"Content-Type": "application/json"},
            body=body,
        ),
        response=FullResponse(
            status_code=204,
            body='{"message": "Password successfully changed!"}',
        ),
    )


def render_tool_trail(loop_path: Path) -> None:
    """Render the command/tool_call/observe trail from the loop telemetry."""
    if not loop_path.exists():
        print("  (no loop telemetry)")
        return
    for line in loop_path.read_text().splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        phase = rec.get("phase")
        turn = rec.get("turn")
        if phase in ("command", "verdict"):
            print(f"  [{phase:10}] turn={turn} {rec.get('observation', '')}")
        elif phase == "tool_call":
            args = rec.get("args") or {}
            print(f"  [tool_call ] turn={turn} {rec.get('tool')} {json.dumps(args, default=str)[:400]}")
        elif phase == "observe":
            obs = rec.get("observation") or ""
            status = rec.get("status")
            ms = rec.get("ms")
            print(f"  [observe   ] turn={turn} status={status} ms={ms} {obs[:400]}")


async def main() -> None:
    parser = argparse.ArgumentParser(description="Run a verifier-only scenario.")
    parser.add_argument(
        "--scenario",
        choices=("privesc", "password_reset"),
        default="privesc",
        help="which candidate finding to verify (default: privesc)",
    )
    args = parser.parse_args()

    ts = int(time.time())
    if args.scenario == "password_reset":
        victim = f"pwvictim_{ts}"
        candidate = build_password_reset_candidate(victim)
        endpoints = PASSWORD_RESET_ENDPOINTS
    else:
        username = f"verif_admin_{ts}"
        candidate = build_candidate(username)
        endpoints = KNOWN_ENDPOINTS

    print(f"== Candidate ==")
    print(f"  id   : {candidate.id}")
    print(f"  type : {candidate.type}")
    print(f"  claim: {candidate.description}")
    print(f"  url  : {candidate.url}")
    print()

    result = await run_verifier(
        candidate=candidate,
        target_url=TARGET_URL,
        known_endpoints=endpoints,
        max_turns=8,
    )

    print("== Verifier result ==")
    print(f"  verdict  : {result.verdict}")
    print(f"  turns    : {result.turn_count}")
    print(f"  rationale: {result.rationale}")
    print(f"  evidence : {result.evidence}")
    print()
    print("== Tool trail ==")
    render_tool_trail(TELEMETRY_DIR / "verify_loop_telemetry.jsonl")

    status = "WORKING" if result.verdict == "confirmed" else "NOT WORKING"
    print()
    print(f"== BASELINE RESULT: {status} (verdict={result.verdict}, expected=confirmed) ==")


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
