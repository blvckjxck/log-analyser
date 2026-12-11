"""Tests for the deterministic parser, Ollama client and FastAPI endpoints.

Ollama is mocked with ``httpx.MockTransport`` — no running server or model
download is required.
"""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
import pytest

from app.config import Settings
from app.llm_client import LLMClientError, OllamaClient, build_fallback_report
from app.log_parser import build_llm_context, parse_logs
from app.main import app, get_llm_client

BRUTE_FORCE_IP = "185.220.101.4"


def nginx_sample() -> str:
    lines: list[str] = []
    for i in range(20):
        lines.append(
            f'203.0.113.7 - - [10/Oct/2026:13:55:{i:02d} +0000] '
            f'"GET /index.html HTTP/1.1" 200 2314 "-" "Mozilla/5.0"'
        )
    for i in range(30):
        lines.append(
            f'{BRUTE_FORCE_IP} - - [10/Oct/2026:13:56:{i:02d} +0000] '
            f'"POST /login HTTP/1.1" 401 512 "-" "python-requests/2.31"'
        )
    for i in range(5):
        lines.append(
            f'203.0.113.10 - - [10/Oct/2026:13:57:{i:02d} +0000] '
            f'"GET /api/checkout HTTP/1.1" 503 178 "-" "Mozilla/5.0"'
        )
    return "\n".join(lines)


def oom_sample() -> str:
    lines = [
        "2026-10-11T10:41:03Z worker-1 | INFO worker started heap_used=180MiB",
        "2026-10-11T10:41:30Z worker-1 | INFO worker processed job_id=101 heap_used=240MiB",
        "2026-10-11T10:41:40Z worker-1 | INFO worker processed job_id=102 heap_used=312MiB",
        "2026-10-11T10:41:50Z worker-1 | INFO worker processed job_id=103 heap_used=420MiB",
        "2026-10-11T10:41:52Z worker-1 | BEFORE-ERROR-MARKER cache almost full",
        "2026-10-11T10:41:53Z worker-1 | ERROR MemoryError: Unable to allocate 268435456 bytes",
        "2026-10-11T10:41:53Z worker-1 | Traceback (most recent call last):",
        "2026-10-11T10:41:53Z worker-1 | MemoryError: Unable to allocate 268435456 bytes",
        "2026-10-11T10:41:54Z worker-1 | ERROR container OOMKilled exit code 137",
        "2026-10-11T10:41:58Z worker-1 | AFTER-ERROR-MARKER container restarting",
    ]
    return "\n".join(lines)


SYSTEMD_SAMPLE = "\n".join(
    [
        "Dec 11 09:20:01 srv1 myapp.service[2210]: Started MyApp service.",
        "Dec 11 09:20:03 srv1 myapp.service[2210]: ERROR Failed to connect to database",
        "Dec 11 09:20:05 srv1 systemd[1]: myapp.service: Main process exited, status=1/FAILURE",
        "Dec 11 09:20:05 srv1 systemd[1]: myapp.service: Failed with result 'exit-code'.",
        "Dec 11 09:20:06 srv1 systemd[1]: myapp.service: "
        "Scheduled restart job, restart counter is at 1.",
    ]
)

FAKE_LLM_REPORT = {
    "overall_severity": "high",
    "summary": "Brute-force login attempts followed by a 503 spike.",
    "incidents": [
        {
            "title": "503 spike on /api/checkout",
            "severity": "high",
            "timestamp": "2026-10-10T13:57:00+00:00",
            "evidence": ['"GET /api/checkout HTTP/1.1" 503'],
            "root_cause": "Upstream became unavailable during 13:57.",
            "recommendation": "Check upstream health and recent deploys.",
        }
    ],
    "security_alerts": [
        {
            "ip": BRUTE_FORCE_IP,
            "pattern": "brute-force login",
            "request_count": 30,
            "description": "30 failed POST /login requests from one IP.",
        }
    ],
}


def make_mock_ollama_client(captured: list[dict]) -> OllamaClient:
    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "model": "mock",
                "message": {
                    "role": "assistant",
                    "content": json.dumps(FAKE_LLM_REPORT),
                },
                "done": True,
            },
        )

    return OllamaClient(Settings(), transport=httpx.MockTransport(handler))


@asynccontextmanager
async def make_api_client(
    captured: list[dict],
) -> AsyncIterator[httpx.AsyncClient]:
    app.dependency_overrides[get_llm_client] = lambda: make_mock_ollama_client(captured)
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client
    finally:
        app.dependency_overrides.clear()


@pytest.fixture
async def api_client() -> AsyncIterator[tuple[httpx.AsyncClient, list[dict]]]:
    captured: list[dict] = []
    async with make_api_client(captured) as client:
        yield client, captured


# ---------------------------------------------------------------------------
# Deterministic parser (unit tests, no HTTP)
# ---------------------------------------------------------------------------


def test_parser_nginx_stats_suspicious_ip_and_templates() -> None:
    parsed = parse_logs(nginx_sample(), source_hint="nginx access log")

    assert parsed.stats.detected_format == "nginx"
    assert parsed.stats.total_lines == 55
    assert parsed.stats.error_count == 5  # only the 5xx responses count here
    assert parsed.stats.top_status_codes["401"] == 30
    assert parsed.stats.top_status_codes["503"] == 5
    assert parsed.stats.top_status_codes["200"] == 20
    assert parsed.stats.time_range["start"] is not None
    assert parsed.stats.time_range["end"] is not None

    suspicious = {str(entry["ip"]): entry for entry in parsed.stats.suspicious_ips}
    assert BRUTE_FORCE_IP in suspicious
    assert suspicious[BRUTE_FORCE_IP]["request_count"] == 30

    login_templates = [t for t in parsed.templates if "/login" in t.template]
    assert login_templates and login_templates[0].count >= 30


def test_parser_oom_patterns_and_context_windows() -> None:
    parsed = parse_logs(oom_sample(), source_hint="docker logs worker-1")

    assert parsed.stats.detected_format == "docker/systemd"
    assert parsed.memory_pattern_count >= 2
    assert parsed.memory_evidence

    windows = "\n".join(parsed.context_windows)
    assert "BEFORE-ERROR-MARKER" in windows
    assert "AFTER-ERROR-MARKER" in windows
    # Repetition must collapse: fewer templates than input lines.
    assert len(parsed.templates) < parsed.stats.total_lines


def test_parser_systemd_detection() -> None:
    parsed = parse_logs(SYSTEMD_SAMPLE)
    assert parsed.stats.detected_format == "docker/systemd"
    assert parsed.stats.error_count >= 1


def test_llm_context_is_compact_but_contains_facts() -> None:
    raw = "\n".join(
        f"2026-10-11T10:00:{i % 60:02d}Z app | INFO request handled status=200 user={1000 + i}"
        for i in range(100)
    ) + "\n2026-10-11T10:01:00Z app | ERROR database exploded"
    parsed = parse_logs(raw)
    context = build_llm_context(parsed)

    assert len(context) < len(raw)
    assert "Deterministic log statistics" in context
    assert "database exploded" in context
    assert "[100x]" in context


def test_fallback_report_flags_oom_as_critical() -> None:
    report = build_fallback_report(parse_logs(oom_sample()))
    assert report.overall_severity == "critical"
    assert any("Out-of-memory" in incident.title for incident in report.incidents)
    assert "fallback" in report.summary.lower()


# ---------------------------------------------------------------------------
# LLM client parsing (mocked transport)
# ---------------------------------------------------------------------------


async def test_llm_client_rejects_non_json_content() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"message": {"role": "assistant", "content": "sorry, no"}}
        )

    client = OllamaClient(Settings(), transport=httpx.MockTransport(handler))
    with pytest.raises(LLMClientError):
        await client.analyze("some context")


async def test_llm_client_accepts_json_embedded_in_prose() -> None:
    content = "Here is the report:\n" + json.dumps(FAKE_LLM_REPORT) + "\nDone."

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": content}})

    client = OllamaClient(Settings(), transport=httpx.MockTransport(handler))
    report = await client.analyze("some context")
    assert report.overall_severity == "high"
    assert report.security_alerts[0].ip == BRUTE_FORCE_IP


# ---------------------------------------------------------------------------
# HTTP API (Ollama mocked via dependency override)
# ---------------------------------------------------------------------------


async def test_health(api_client: tuple[httpx.AsyncClient, list[dict]]) -> None:
    client, _captured = api_client
    response = await client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["model"] == Settings().LLM_MODEL


async def test_index_page_has_tabs_and_demo_buttons(
    api_client: tuple[httpx.AsyncClient, list[dict]],
) -> None:
    client, _captured = api_client
    response = await client.get("/")
    assert response.status_code == 200
    html = response.text
    assert "Nginx 503 Spike" in html
    assert "Docker OOM Memory Leak" in html
    assert "Systemd Service Crash Loop" in html
    assert "/analyze/text" in html
    assert "/analyze/file" in html


async def test_analyze_text_uses_structured_output(
    api_client: tuple[httpx.AsyncClient, list[dict]],
) -> None:
    client, captured = api_client
    response = await client.post(
        "/analyze/text",
        json={"raw_logs": nginx_sample(), "source_hint": "nginx access log"},
    )
    assert response.status_code == 200
    body = response.json()

    # Merged report: LLM part + deterministic stats.
    assert body["overall_severity"] == "high"
    assert body["incidents"][0]["title"] == "503 spike on /api/checkout"
    assert body["security_alerts"][0]["ip"] == BRUTE_FORCE_IP
    assert body["stats"]["detected_format"] == "nginx"
    assert body["stats"]["top_status_codes"]["401"] == 30

    # Exactly one Ollama call, with Structured Outputs schema for the
    # LLM part only (no stats field) and deterministic facts in the prompt.
    assert len(captured) == 1
    payload = captured[0]
    assert payload["stream"] is False
    assert payload["model"] == Settings().LLM_MODEL
    schema_properties = payload["format"]["properties"]
    assert set(schema_properties) == {
        "overall_severity",
        "summary",
        "incidents",
        "security_alerts",
    }
    user_content = payload["messages"][1]["content"]
    assert "Deterministic log statistics" in user_content
    assert BRUTE_FORCE_IP in user_content


async def test_analyze_file(api_client: tuple[httpx.AsyncClient, list[dict]]) -> None:
    client, _captured = api_client
    response = await client.post(
        "/analyze/file",
        files={"file": ("nginx.log", nginx_sample().encode(), "text/plain")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["stats"]["total_lines"] == 55
    assert body["stats"]["detected_format"] == "nginx"


async def test_analyze_file_rejects_unknown_extension(
    api_client: tuple[httpx.AsyncClient, list[dict]],
) -> None:
    client, _captured = api_client
    response = await client.post(
        "/analyze/file",
        files={"file": ("payload.exe", b"MZ", "application/octet-stream")},
    )
    assert response.status_code == 400


async def test_analyze_text_rejects_empty_logs(
    api_client: tuple[httpx.AsyncClient, list[dict]],
) -> None:
    client, _captured = api_client
    response = await client.post("/analyze/text", json={"raw_logs": "   "})
    assert response.status_code == 422
