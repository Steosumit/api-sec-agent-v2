---
id: business_logic
name: Business Logic Flaws
triggers:
  finding_types:
    - mass_assignment
    - improper_assets_management
    - security_misconfiguration
    - excessive_data_exposure
  url_patterns:
    - "*\\?*(price|quantity|amount|qty|coupon|discount|total|role|admin|is_admin)=*"
    - "*/checkout*"
    - "*/order*"
    - "*/cart*"
    - "*/register*"
    - "*/account*"
    - "*/profile*"
  owasp_categories:
    - "API3:2023 - Broken Object Property Level Authorization"
    - "API4:2023 - Unrestricted Resource Consumption"
    - "API6:2023 - Unrestricted Access to Sensitive Business Flows"
    - "API8:2023 - Security Misconfiguration"
  keywords:
    - business_logic
    - race_condition
    - mass_assignment
    - price
    - quantity
    - role=admin
    - workflow skip
---

# Business Logic Flaws

## Applies when
- candidate.type ∈ {mass_assignment, improper_assets_management, security_misconfiguration, excessive_data_exposure}
- candidate.url is a write endpoint (`POST` / `PUT` / `PATCH`) that accepts client-controlled fields (price, role, isAdmin, balance, ownerId, status), OR a privileged action endpoint called by a non-admin token.

## Required evidence
- Mass assignment: the flag being stored is NOT proof. CONFIRM by (a) logging in with the escalated account via `capture_auth_token` and performing a privileged action (e.g. delete another user's data) and observing it succeed, OR (b) reading back the resource through a documented endpoint that exposes the role.
- BFLA: a privileged action succeeding without the required authorization — NOT a 403, NOT a redirect.
- JWT with no `admin` claim does NOT disprove privilege escalation (server resolves role from DB).
- Negative price / quantity / workflow-step skip are signals — confirm by completing the resulting state-changing action.

## Probe recipe examples(≤ 2 rounds)

### Round 1 — reproduce (authenticated as normal user)
```python
# Mass assignment — append privileged field to the registration / profile body
http_request(
    method="POST",
    url=candidate.url,
    headers={"Content-Type": "application/json"},
    body='{"username":"attacker","password":"x","role":"admin"}',
    authenticated=True,
    token_name="normal",
)

# BFLA — call admin-only endpoint with a normal user's token
http_request(
    method="DELETE",
    url=candidate.url,           # e.g. /admin/users/42
    authenticated=True,
    token_name="normal",
)
```

### Round 2 — negative control (anonymous)
```python
http_request(
    method="POST",
    url=candidate.url,
    headers={"Content-Type": "application/json"},
    body='{"username":"attacker","password":"x","role":"admin"}',
    authenticated=False,
)
```

## Token capture (critical for the escalation chain)
After R1 returns, parse the response body for an auth token. The `http_request`
tool emits a `[TOKEN] Found <key> in this response. Call capture_auth_token …`
hint when the JSON body has one of `auth_token` / `access_token` / `token`.

```python
capture_auth_token(name="escalated", token=<value>)
```

Then confirm server-side enforcement with the escalated token:
```python
http_request(
    method="DELETE",
    url="https://api.target/api/admin/users/1",
    authenticated=True,
    token_name="escalated",
)
```

## Decision shortcut
- R1 returns escalated account AND admin-action with `token_name="escalated"` succeeds → `submit_verdict(verdict="confirmed", …)`
- R1 returns the flag but admin-action with `token_name="escalated"` is rejected (403) → `submit_verdict(verdict="inconclusive", …)`
- Normal user succeeds at admin action AND anon is denied → `submit_verdict(verdict="confirmed", rationale="BFLA: privileged action succeeded with non-admin token", …)`
- Anonymous ALSO succeeds → out of scope (broken auth, not authz) — `submit_verdict(verdict="rejected", …)`

## Out of scope
- Race conditions / parallel double-spend — no concurrent-call tool exists in `tools.py`. Mark `inconclusive`, recommend a parallel-call skill (future work).
- Step-skip / multi-step workflow violations — needs an interactive sequencing tool not in `tools.py`. Mark `inconclusive`.
- Broken authentication (password reset without current password) — see SYSTEM_PROMPT rule 3 broken-auth branch; needs victim + attacker registration, not in current scope.

## Remediation Summary
- Server-side price/qty validation against signed cart state.
- Atomic operations (DB transactions) for any state change.
- Step tokens / state machine guards for multi-step workflows.
