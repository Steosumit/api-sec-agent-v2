---
id: idor
name: IDOR / BOLA
triggers:
  finding_types:
    - broken_object_level_authorization
    - broken_function_level_authorization
  url_patterns:
    - "*/users/*\\d+"
    - "*/orders/*\\d+"
    - "*/items/*\\d+"
    - "*\\?*id=\\d+"
  owasp_categories:
    - "API1:2023 - Broken Object Level Authorization"
    - "API5:2023 - Broken Function Level Authorization"
  keywords:
    - idor
    - bola
    - object-level
    - other user
---

# IDOR / BOLA

## Applies when
- candidate.type ∈ {broken_object_level_authorization, broken_function_level_authorization}
- candidate.owasp_category ∈ {API1:2023 - Broken Object Level Authorization, API5:2023 - Broken Function Level Authorization}
- candidate.url carries an object identifier (numeric path segment or `*?*id=` query param)

## Required evidence
- Cross-tenant content or exact sensitive data the caller should not receive.
- 200 + body length delta after ID swap is a signal, NOT proof — read the body for another user's data (email, id, role, balance, address).
- Reflection of an attacker-supplied id in the response is NOT proof.
- Encoded IDs (base64, hex) and nested JSON user ids count; opaque IDs do not replace authz.

## Probe recipe examples (≤ 2 rounds)

### Round 1 — reproduce the claim (authenticated, caller's token)
```python
http_request(
    method="GET",
    url=tamper_object_id(candidate.url, new_id="2"),
    authenticated=True,
    token_name="default",
)
```

### Round 2 — negative control (anonymous)
```python
http_request(
    method="GET",
    url=tamper_object_id(candidate.url, new_id="2"),
    authenticated=False,
)
```

For non-sequential ids (UUIDs, base64, hashids), construct the URL directly —
tamper_object_id only handles trailing numeric segments (regex `(\D)(\d+)(/?)$`).

## Token capture (when needed)
For two-account scenarios, watch for `[TOKEN] Found …` after a login/register call:
```python
capture_auth_token(name="caller", token=<value>)
capture_auth_token(name="victim", token=<value>)
```
Then re-call http_request with token_name="caller" for R1 and
token_name="victim" for the negative-control variant.

## Decision shortcut
- R1 returns foreign data AND R2 denied → `submit_verdict(verdict="confirmed", …)`
- R1 returns the same data anonymously → `submit_verdict(verdict="rejected", …)`
- R1 returns only the caller's own data → `submit_verdict(verdict="inconclusive", …)`
- R1 returns 401 to authenticated caller → `submit_verdict(verdict="rejected", …)`

## Out of scope
- BFLA (admin-only endpoints) when the finding shows role-tier access, not object access — route to the business-logic skill.
- Excessive data exposure where the leak is identical to all callers (no cross-tenant differential).

## Remediation Summary
- Authorize every object access server-side.
- Opaque IDs do not replace authz — pair them with an ownership check.
