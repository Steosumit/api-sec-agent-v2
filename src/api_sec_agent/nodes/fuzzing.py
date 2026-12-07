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
FFUF_OUTPUT_FILE = "/tmp/ffuf_output.json"
NUCLEI_TIMEOUT = 600
NUCLEI_OUTPUT_FILE = "/tmp/nuclei_output.json"


# Helper functions to parse the output of commands
def _parse_nuclei_output(lines: list[str]) -> list[EndpointInfo]:
    endpoints = []
    for line in lines:
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue

        url = data.get("matched-at") or data.get("url", "")
        if not url:
            continue

        info = data.get("info", {})
        severity = info.get("severity", "")
        name = info.get("name", data.get("template-id", ""))
        endpoints.append(EndpointInfo(
            url=url,
            method=str(data.get("method", "GET")).upper(),
            purpose=f"nuclei [{severity}]: {name}",
        ))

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

    tmp_file = FFUF_OUTPUT_FILE

    try:
        cmd = [
            "ffuf",
            "-u", f"{base}FUZZ",
            "-w", wordlist_path,
            "-o", tmp_file,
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

        with open(tmp_file) as f:
            raw_json = f.read()

    finally:
        os.unlink(tmp_file)

    return _parse_ffuf_output(raw_json, base)

async def run_nuclei(target_url: str, templates: str = "") -> list[EndpointInfo]:
    """Run nuclei against target. Returns discovered endpoints with vuln tags."""
    if not nuclei_available():
        logger.warning("nuclei not found on PATH — skipping")
        return []

    tmp_file = NUCLEI_OUTPUT_FILE

    cmd = [
    "nuclei", "-u", target_url,
    "-j",           # JSONL format
    "-silent",
    "-timeout", "10",
    "-jle", tmp_file,   # write JSONL to file (stdout won't have it)
    *([ "-t", templates] if templates.split(',') else []),  # omit for defaults
]

    logger.info("Running nuclei: %s", " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=NUCLEI_TIMEOUT)
        except asyncio.TimeoutError:
            proc.kill()
            logger.warning("nuclei timed out after %ds", NUCLEI_TIMEOUT)
            return []

        if proc.returncode not in (0, None):
            logger.warning("nuclei exited %d: %s", proc.returncode, stderr.decode().strip()[:500])
            return []

    except Exception as e:
        logger.warning("nuclei scan failed: %s", e)
        return []

    return _parse_nuclei_output(stdout.decode().splitlines())
