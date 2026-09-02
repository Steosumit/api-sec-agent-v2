"""Emit completed verifier batches so downstream consumers (Final CRS adapter)
can pull or receive them.

`BatchStore` is a tiny in-memory deque (with optional JSONL mirror to disk) of
the most recent `AgentVerdictBatch` objects, keyed by epoch seconds. The store
is process-local and survives only the agent's lifetime — that's intentional:
consumers should be idempotent and resilient to agent restarts.

`emit_batch(state)` is called from `secondary_testing_node` after the verifier
loop completes. It builds the batch, persists it, optionally POSTs to a
callback URL, and returns the batch for the caller to log.
"""

from __future__ import annotations

import logging
import os
import threading
from collections import deque
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx

from src.api_sec_agent.models import PrimaryFinding
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.verifier.models import AgentFinding, AgentVerdictBatch

logger = logging.getLogger(__name__)


def _verifier_callback_url() -> str:
    return os.environ.get("API_SEC_ADAPTER_CALLBACK_URL", "").strip()


def _verifier_batches_dir() -> Path | None:
    raw = os.environ.get("API_SEC_VERIFIER_BATCHES_PATH", "").strip()
    if not raw:
        return None
    path = Path(raw)
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.warning("Could not create verifier batches dir %s: %s", path, exc)
        return None
    return path


def _verifier_max_batches() -> int:
    try:
        value = int(os.environ.get("API_SEC_VERIFIER_MAX_BATCHES", "50"))
    except ValueError:
        return 50
    return max(1, value)


def _agent_version() -> str:
    return os.environ.get("API_SEC_AGENT_VERSION", "0.1.0").strip() or "0.1.0"


def _finding_from_dict(entry: dict[str, Any]) -> AgentFinding:
    """Coerce a verified PrimaryFinding dict (already `model_dump()`-shaped)
    into the wire-level AgentFinding.

    The verifier's `verified_findings` already carries `request` / `response`
    snapshots; we carry them through into `evidence` / top-level so the
    consumer has the full picture.
    """
    method = str(entry.get("method") or "")
    url = str(entry.get("url") or "")

    request = entry.get("request") if isinstance(entry.get("request"), dict) else None
    response = entry.get("response") if isinstance(entry.get("response"), dict) else None

    evidence: dict[str, Any] = {}
    if request:
        evidence["request"] = request
    if response:
        evidence["response"] = response
    raw_evidence = entry.get("evidence")
    if raw_evidence:
        evidence["primary_evidence"] = str(raw_evidence)

    verification = entry.get("verification") or {}
    probe_evidence = verification.get("probe_evidence") or []
    if not isinstance(probe_evidence, list):
        probe_evidence = [str(probe_evidence)]

    try:
        finding_id = str(entry.get("id") or uuid4().hex[:12])
    except Exception:  # noqa: BLE001
        finding_id = uuid4().hex[:12]

    cvss = entry.get("cvss", 0.0)
    try:
        cvss = float(cvss)
    except (TypeError, ValueError):
        cvss = 0.0

    confidence = (verification or {}).get("confidence", entry.get("confidence", 0.5))
    try:
        confidence = float(confidence)
    except (TypeError, ValueError):
        confidence = 0.5

    return AgentFinding(
        id=finding_id,
        type=str(entry.get("type") or "unknown"),
        severity=str(entry.get("severity") or "info"),
        title=str(entry.get("title") or entry.get("type") or "Finding"),
        description=str(entry.get("description") or ""),
        endpoint_method=method or None,
        endpoint_path=_extract_path(url) if url else None,
        endpoint_url=url or None,
        owasp_category=str(entry.get("owasp_category") or ""),
        cvss=cvss,
        confidence=confidence,
        rationale=str(verification.get("rationale") or ""),
        evidence=evidence,
        request=request,
        response=response,
        probe_evidence=[str(p) for p in probe_evidence if p is not None],
    )


def _extract_path(url: str) -> str | None:
    if not url:
        return None
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        if parsed.path:
            return parsed.path
    except Exception:  # noqa: BLE001
        return None
    return None


def _mint_scan_id() -> str:
    return "scan_" + uuid4().hex[:12]


class BatchStore:
    """Thread-safe in-memory queue of recent batches, with optional disk mirror.

    Batches are keyed by epoch seconds (float). Each batch is also written to
    `<dir>/<scan_id>.json` if `API_SEC_VERIFIER_BATCHES_PATH` is set, providing
    a durable mirror that survives a UI/WebSocket-only invocation.
    """

    def __init__(self, max_items: int | None = None, mirror_dir: Path | None = None) -> None:
        self._lock = threading.Lock()
        self._batches: dict[str, AgentVerdictBatch] = {}
        maxlen = max_items if max_items is not None else _verifier_max_batches()
        self._order: deque[str] = deque(maxlen=maxlen)
        self._mirror_dir = mirror_dir or _verifier_batches_dir()

    def add(self, batch: AgentVerdictBatch) -> None:
        maxlen_int = self._order.maxlen or 0
        with self._lock:
            self._batches[batch.scan_id] = batch
            self._order.append(batch.scan_id)
            while len(self._batches) > maxlen_int:
                evict = self._order.popleft()
                self._batches.pop(evict, None)

        if self._mirror_dir is not None:
            try:
                target = self._mirror_dir / f"{batch.scan_id}.json"
                target.write_text(batch.model_dump_json(indent=2), encoding="utf-8")
            except OSError as exc:
                logger.warning("Failed to mirror batch to %s: %s", self._mirror_dir, exc)

    def latest(self, since: float | None = None) -> list[AgentVerdictBatch]:
        """Return batches emitted at or after `since` (epoch seconds).

        If `since` is None or empty, returns the single most recent batch.
        """
        with self._lock:
            batches = [self._batches[sid] for sid in self._order if sid in self._batches]
        if not since:
            return [batches[-1]] if batches else []

        try:
            threshold = float(since)
        except (TypeError, ValueError):
            return [batches[-1]] if batches else []

        return [batch for batch in batches if batch.emitted_at.timestamp() >= threshold]

    def get(self, scan_id: str) -> AgentVerdictBatch | None:
        with self._lock:
            return self._batches.get(scan_id)

    def __len__(self) -> int:
        with self._lock:
            return len(self._batches)


_STORE: BatchStore | None = None
_STORE_LOCK = threading.Lock()


def get_batch_store() -> BatchStore:
    """Return the process-wide singleton BatchStore."""
    global _STORE
    if _STORE is None:
        with _STORE_LOCK:
            if _STORE is None:
                _STORE = BatchStore()
    return _STORE


def reset_batch_store_for_tests() -> None:
    """Reset the singleton — only call from tests."""
    global _STORE
    with _STORE_LOCK:
        _STORE = None


def emit_batch(state: AgentState) -> AgentVerdictBatch:
    """Build an AgentVerdictBatch from a post-verification AgentState and store it.

    Returns the stored batch. If `API_SEC_ADAPTER_CALLBACK_URL` is set, also
    POSTs the batch there (best-effort, logged on failure — never raises).
    """
    verified = state.get("verified_findings") or []
    findings = [_finding_from_dict(_normalize_entry(v)) for v in verified]

    target = str(state.get("target_url") or "")
    scan_id = _mint_scan_id()

    discovered = state.get("discovered_endpoints") or []
    discovered_payload: list[dict[str, Any]] = []
    for ep in discovered:
        if isinstance(ep, PrimaryFinding):
            continue
        if hasattr(ep, "model_dump"):
            discovered_payload.append(ep.model_dump())
        elif isinstance(ep, dict):
            discovered_payload.append(ep)

    batch = AgentVerdictBatch(
        scan_id=scan_id,
        target=target,
        findings=findings,
        agent_version=_agent_version(),
        target_url=target or None,
        discovered_endpoints=discovered_payload,
        workflow_steps=len(state.get("workflow_sequence") or []),
    )

    get_batch_store().add(batch)

    callback_url = _verifier_callback_url()
    if callback_url:
        _notify_callback(callback_url, batch)

    logger.info(
        "Emitted verifier batch scan_id=%s target=%s findings=%d",
        scan_id,
        target,
        len(findings),
    )
    return batch


def _normalize_entry(entry: Any) -> dict[str, Any]:
    if isinstance(entry, dict):
        return entry
    if hasattr(entry, "model_dump"):
        return entry.model_dump()
    return {"type": "unknown", "title": str(entry), "severity": "info"}


def _notify_callback(url: str, batch: AgentVerdictBatch) -> None:
    """Best-effort POST to the adapter. Logs but never raises."""
    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.post(url, content=batch.model_dump_json())
            if resp.status_code >= 400:
                logger.warning(
                    "Verifier callback %s returned %d: %s",
                    url,
                    resp.status_code,
                    resp.text[:200],
                )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Verifier callback %s failed: %s", url, exc)