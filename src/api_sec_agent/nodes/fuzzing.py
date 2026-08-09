import asyncio
import json
import logging
import os
import shutil
import tempfile

from decouple import config

from src.api_sec_agent.models import EndpointInfo

logger = logging.getLogger(__name__)

FFUF_TIMEOUT = 300
NUCLEI_TIMEOUT = 600


def ffuf_available() -> bool:
    return shutil.which("ffuf") is not None


def nuclei_available() -> bool:
    return shutil.which("nuclei") is not None


async def discover_endpoints(target_url: str, wordlist_path: str) -> list[EndpointInfo]:
    if not ffuf_available():
        logger.warning("ffuf not found on PATH — skipping directory fuzzing")
        return []

    if not os.path.isfile(wordlist_path):
        logger.warning("Wordlist not found at %s — skipping fuzzing", wordlist_path)
        return []

    base = target_url.rstrip("/") + "/"
    threads = config("FFUF_THREADS", default="50")

    tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    tmp.close()

    try:
        cmd = [
            "ffuf",
            "-u", f"{base}FUZZ",
            "-w", wordlist_path,
            "-o", tmp.name,
            "-of", "json",
            "-t", threads,
            "-ac",
            "-s",
        ]

        logger.info("Running ffuf: %s", " ".join(cmd))

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )

        try:
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=FFUF_TIMEOUT)
        except asyncio.TimeoutError:
            proc.kill()
            logger.warning("ffuf timed out after %ds", FFUF_TIMEOUT)
            return []

        if proc.returncode != 0:
            stderr_text = stderr.decode().strip()
            logger.warning("ffuf exited with code %d: %s", proc.returncode, stderr_text[:500])
            return []

        with open(tmp.name) as f:
            raw_json = f.read()

    finally:
        os.unlink(tmp.name)

    return _parse_ffuf_output(raw_json, base)


async def run_nuclei(target_url: str, templates: str = "") -> list[EndpointInfo]:
    """Run nuclei against the target to discover known-vulnerable paths/endpoints.

    Enabled only when the `nuclei` binary is on PATH. Controlled by
    NUCLEI_TEMPLATES (path to a template or directory); when empty, uses nuclei's
    default template set. Returns discovered endpoints plus any detected
    vulnerability tags as purposes.
    """
    if not nuclei_available():
        logger.warning("nuclei not found on PATH — skipping nuclei scanning")
        return []

    cmd = [
        "nuclei",
        "-u", target_url,
        "-jsonl", "-o", "-",
        "-silent",
        "-timeout", "10",
    ]
    if templates:
        cmd += ["-t", templates]
    if not templates:
        cmd += ["-templates", "-ut"]

    logger.info("Running nuclei: %s", " ".join(cmd))

    tmp = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False)
    tmp.close()

    cmd[cmd.index("-o") + 1] = tmp.name

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=NUCLEI_TIMEOUT)
        except asyncio.TimeoutError:
            proc.kill()
            logger.warning("nuclei timed out after %ds", NUCLEI_TIMEOUT)
            return []

        if proc.returncode not in (0, None):
            stderr_text = stderr.decode().strip()
            logger.warning("nuclei exited with code %d: %s", proc.returncode, stderr_text[:500])
            return []

        with open(tmp.name) as f:
            raw_lines = [ln for ln in f if ln.strip()]
    except Exception as e:
        logger.warning("nuclei scan failed: %s", e)
        return []
    finally:
        os.unlink(tmp.name)

    return _parse_nuclei_output(raw_lines)


def _parse_nuclei_output(raw_lines: list[str]) -> list[EndpointInfo]:
    endpoints: list[EndpointInfo] = []
    for line in raw_lines:
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue

        url = data.get("matched-at") or data.get("url", "")
        if not url:
            continue
        method = str(data.get("method", "GET")).upper()
        template = data.get("template-id", "")
        severity = data.get("info", {}).get("severity", "")
        name = data.get("info", {}).get("name", template)
        purpose = f"nuclei [{severity}]: {name}"
        endpoints.append(EndpointInfo(url=url, method=method, purpose=purpose))

    return endpoints


def _parse_ffuf_output(raw_json: str, base_url: str) -> list[EndpointInfo]:
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        logger.warning("ffuf output was not valid JSON")
        return []

    results = data.get("results", [])
    endpoints = []

    for r in results:
        path = r.get("input", {}).get("FUZZ", "")
        status = r.get("status", 0)
        url = r.get("url", f"{base_url}{path}")
        content_type = r.get("content_type", "")

        endpoints.append(EndpointInfo(
            url=url,
            method="GET",
            purpose=f"Fuzzed [{status}]: /{path} ({content_type})",
        ))

    return endpoints
