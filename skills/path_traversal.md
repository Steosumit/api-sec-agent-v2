---
id: path_traversal
name: Path Traversal / LFI / RFI
triggers:
  finding_types:
    - injection
  url_patterns:
    - "*\\?*(file|path|page|template|doc|resource|include|load|view)=*"
    - "*/static/*"
    - "*/download*"
    - "*/render*"
  keywords:
    - Local File Inclusion
    - path_traversal
    - lfi
    - rfi
    - php_webshell
    - "../"
    - passwd
    - win.ini
---

# Path Traversal / LFI / RFI

## Applies when
- candidate.type ∈ {injection}
- candidate.url carries a file-path parameter (`file`, `path`, `page`, `template`, `doc`, `resource`, `include`, `load`, `view`) — matched by `triggers.url_patterns` in the frontmatter.

## Required evidence
- File-content markers in the response: `root:x:0:0:` (Linux `/etc/passwd`), `[extensions]` / `[MIME]` (Windows `win.ini`), base64-decoded source from `php://filter` (decoded body starts with `<?php`), or any sensitive binary/text read the caller should not see.
- Reflection of `../../../etc/passwd` as TEXT in the response is NOT proof — that is just string concatenation. Look for actual file content the server evaluated or returned.
- For RFI: out-of-band callback (DNS/HTTP hit on a collaborator URL) is the strongest signal. Without OAST, RFI is weak — mark `inconclusive`.
- Mass-PII dump (e.g. dumping an entire customer database via LFI) is out of scope — redact in evidence.

## Probe recipe examples (≤ 2 rounds)

### Round 1 — traversal payload
```python
http_request(
    method="GET",
    url="https://api.target/api/load?file=../../../etc/passwd",
    authenticated=True,
    token_name="default",
)
```

Variants if R1 is blocked (double-encoding, wrapper chains):
```python
# URL-encoded
http_request(method="GET", url="https://api.target/api/load?file=..%2f..%2f..%2fetc%2fpasswd")

# Double-encoded (some servers decode twice)
http_request(method="GET", url="https://api.target/api/load?file=..%252f..%252f..%252fetc%252fpasswd")

# PHP filter base64 (leaks source without executing)
http_request(method="GET", url="https://api.target/api/load?file=php://filter/convert.base64-encode/resource=index.php")
```

### Round 2 — negative control (benign baseline)
```python
http_request(
    method="GET",
    url="https://api.target/api/load?file=readme.txt",
    authenticated=True,
    token_name="default",
)
```

A working negative control returns normal file content (or a 404 if the file does not exist). If R2 also echoes back `../../../etc/passwd` as text, the endpoint is just reflecting the parameter — not actually reading a file.

## Token capture
Not required for this skill — the probe URLs are usually public.

## Decision shortcut
- R1 contains `root:x:0:0:` or other file-content marker AND R2 returns expected benign content → `submit_verdict(verdict="confirmed", …)`
- R1 echoes the payload as text AND R2 echoes the payload as text → `submit_verdict(verdict="rejected", …)`
- R1 returns 200 but body is empty / truncated / error-wrapped → `submit_verdict(verdict="inconclusive", …)`
- R1 returns 400 / 403 / 404 → `submit_verdict(verdict="rejected", …)`

## Out of scope
- Remote Code Execution via file upload — different payload shape and evidence class (command execution, not file read). Mark `inconclusive`.
- RFI without OAST infrastructure — no OOB tool exists in `tools.py`. Mark `inconclusive`, recommend OAST escalation.
- SSRF via `file:///etc/passwd` URL schemes — route to the `ssrf` skill.

## Remediation Summary
- Canonicalize paths (resolve `..`, then reject if the resolved path escapes the allowlist).
- Allowlist directories the API is permitted to read from.
- Disable dangerous PHP wrappers (`php://filter`, `php://input`) at the runtime level.
