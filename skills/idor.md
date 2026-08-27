---
name: idor
version: 1.0.0
description: Verify Broken Object Level Authorization (BOLA / IDOR) by re-testing object id swaps with authenticated and anonymous http_request probes
triggers:
  type:
    - broken_object_level_authorization
    - information_disclosure
  owasp:
    - "API1:2023 - Broken Object Level Authorization"
  url_pattern: ""
---

# IDOR / BOLA

## Applies when
- `candidate.type` ∈ `{broken_object_level_authorization, information_disclosure}`
- `candidate.owasp_category` is `API1:2023 - Broken Object Level Authorization`
- `candidate.url` contains an object identifier (numeric path segment, `account_id` / `user_id` / `order_id` query param, base64 id, nested JSON user id, GraphQL object id)

## Required evidence
- **Cross-tenant content or exact sensitive data** that the caller should not receive (per SYSTEM_PROMPT rule 3, BOLA / BFLA branch).
- 200 + body length delta after ID swap is a *signal*, not proof — confirm by reading the body and spotting another user's object (email, id, role, balance, address).
- Reflection of an attacker-supplied id in the response body alone is NOT proof.
- Encoded IDs (base64, hex) and nested JSON user ids count; opaque IDs do not replace authz.

## Probe recipe (≤ 2 rounds)

### Round 1 — reproduce the claim (authenticated as caller)
Send the candidate's request as the authenticated user, but with the object id swapped to one the caller does NOT own. If the candidate URL has a sequential numeric id, use `tamper_object_id(url, new_id="2")` to produce the variant; otherwise construct the URL directly.

```python
http_request(
    method="GET",
    url=tamper_object_id(candidate.url, new_id="2"),  # or your foreign id
    authenticated=True,
    token_name="default",
)
```

What to look for in the response body: foreign user data (other email, other order contents, other role) that the caller's token has no business reading.

### Round 2 — negative control (anonymous)
Re-send the same foreign-id URL WITHOUT authentication. This is the canonical negative control for authz findings.

```python
http_request(
    method="GET",
    url=tamper_object_id(candidate.url, new_id="2"),
    authenticated=False,
)
```

A working negative control returns 401 / 403 / 404, or an empty body — anything that proves the response in Round 1 was gated by the caller's auth, not publicly readable. If Round 2 also returns the same data anonymously, the finding is not an authz issue and should be rejected.

## Worked example

Candidate: `GET https://api.target/users/1` returning user 1's profile.

```python
# Round 1 — authenticated as user 1, request user 2
foreign = tamper_object_id(candidate.url, new_id="2")
add_note(key="r1_url", value=foreign)
http_request(method="GET", url=foreign, authenticated=True, token_name="default")
# Observation: status=200, body contains user 2's email — cross-tenant leak.

# Round 2 — anonymous, same foreign id
http_request(method="GET", url=foreign, authenticated=False)
# Observation: status=401 — confirms the leak in Round 1 was authz-gated.
```

If the API uses non-sequential ids (UUIDs, base64, hashids), swap via direct URL construction rather than `tamper_object_id`, which only handles trailing numeric segments.

## Decision shortcut
- **Round 1 returns foreign data AND Round 2 is denied** → `submit_verdict(verdict="confirmed", rationale="cross-tenant data returned to a different user's token, anonymous access denied", evidence=<R1 body excerpt>)`
- **Round 1 returns the same data anonymously** → `submit_verdict(verdict="rejected", rationale="endpoint is not authz-gated — anonymous caller receives the same object", evidence=<R2 body>)`
- **Round 1 returns only the caller's own data** (e.g. server resolved `2` back to caller's id) → `submit_verdict(verdict="inconclusive", rationale="could not trigger cross-tenant access; behavior is consistent with correct authz", evidence=<R1 body>)`
- **R1 returns 401 to authenticated caller** → `submit_verdict(verdict="rejected", rationale="candidate is false positive — endpoint denies the caller for the foreign id", evidence=<R1 status>)`

## Out of scope
- Broken Function Level Authorization (BFLA) — admin-only endpoints accessed by a normal user. See `business-logic` skill for that workflow (BFLA evidence requires performing a privileged action with the escalated account, not just reading a foreign object).
- Excessive data exposure where the leak is the same to all callers (no cross-tenant differential).
