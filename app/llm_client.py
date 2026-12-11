"""Asynchronous Ollama client using Ollama Structured Outputs.

The Pydantic schema of :class:`~app.schemas.LLMAnalysisReport` is sent to
Ollama in the ``format`` field of ``/api/chat``, so the model is forced to
return matching JSON. The response is still parsed defensively (dict,
JSON string, or JSON embedded in prose) and validated with Pydantic.
"""

from __future__ import annotations

import json
import logging
import re
from typing import TYPE_CHECKING

import httpx
from pydantic import ValidationError

from .config import Settings
from .log_parser import extract_timestamp
from .schemas import IncidentItem, LLMAnalysisReport, SecurityAlert

if TYPE_CHECKING:
    from .log_parser import ParsedLogContext

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a senior SRE / DevOps engineer performing log incident analysis.

Strict rules:
- Base your analysis ONLY on the deterministic statistics, compressed templates,
  error spikes and context-window log fragments provided by the user.
- NEVER invent timestamps, IP addresses, status codes, hostnames, services or
  errors that are not present in the provided material.
- For every incident, copy the exact timestamp from the evidence when it is
  available (otherwise use null) and quote evidence lines verbatim from the
  provided fragments (trimming whitespace or a trailing ellipsis is allowed).
- Distinguish facts from hypotheses in root_cause: phrase uncertain causes
  with "likely/probably" and name the missing evidence.
- Only report security alerts for IPs/patterns actually present in the stats
  or fragments (e.g. brute-force logins, 5xx/4xx floods from one IP).
- Recommendations must be concrete and actionable (checks, limits, restarts,
  config or code fixes), ordered by immediate impact.
- If the material shows no anomalies, return overall_severity "healthy" with
  empty incidents/security_alerts and say so in the summary.
- Respond with JSON only, matching the provided schema exactly."""


class LLMClientError(RuntimeError):
    """Raised when Ollama is unreachable, times out, or returns bad output."""


def _parse_llm_content(content: object) -> LLMAnalysisReport:
    """Defensively parse an Ollama ``message.content`` into the report model."""
    data: object
    if isinstance(content, dict):
        data = content
    elif isinstance(content, str):
        text = content.strip()
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            match = re.search(r'\{.*\}', text, re.DOTALL)
            if match is None:
                raise LLMClientError(
                    f'LLM returned non-JSON content: {text[:300]!r}'
                ) from None
            try:
                data = json.loads(match.group(0))
            except json.JSONDecodeError as exc:
                raise LLMClientError(
                    f'LLM returned malformed JSON: {text[:300]!r}'
                ) from exc
    else:
        raise LLMClientError(f'Unexpected LLM content type: {type(content).__name__}')

    try:
        return LLMAnalysisReport.model_validate(data)
    except ValidationError as exc:
        raise LLMClientError(f'LLM JSON failed schema validation: {exc}') from exc


class OllamaClient:
    """Thin async wrapper around Ollama's ``/api/chat`` endpoint."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    @property
    def model(self) -> str:
        return self._settings.LLM_MODEL

    async def analyze(self, compact_context: str) -> LLMAnalysisReport:
        """Send the preprocessed log context to Ollama and validate the reply."""
        payload: dict[str, object] = {
            'model': self._settings.LLM_MODEL,
            'messages': [
                {'role': 'system', 'content': SYSTEM_PROMPT},
                {
                    'role': 'user',
                    'content': (
                        'Analyze the following preprocessed application logs. '
                        'Use only this material.\n\n' + compact_context
                    ),
                },
            ],
            'stream': False,
            # Ollama Structured Outputs: constrain decoding to our schema.
            'format': LLMAnalysisReport.model_json_schema(),
            'options': {'temperature': 0.0},
        }

        try:
            async with httpx.AsyncClient(
                base_url=self._settings.OLLAMA_BASE_URL.rstrip('/'),
                timeout=self._settings.OLLAMA_TIMEOUT,
                transport=self._transport,
            ) as client:
                response = await client.post('/api/chat', json=payload)
                response.raise_for_status()
        except httpx.TimeoutException as exc:
            raise LLMClientError(
                f'Ollama request timed out after {self._settings.OLLAMA_TIMEOUT}s '
                f'(model={self._settings.LLM_MODEL})'
            ) from exc
        except httpx.ConnectError as exc:
            raise LLMClientError(
                f'Cannot connect to Ollama at {self._settings.OLLAMA_BASE_URL} '
                f'(is `ollama serve` running?): {exc}'
            ) from exc
        except httpx.HTTPStatusError as exc:
            body = exc.response.text[:300] if exc.response is not None else ''
            raise LLMClientError(
                f'Ollama returned HTTP {exc.response.status_code}: {body}'
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMClientError(f'Ollama request failed: {exc}') from exc

        try:
            envelope = response.json()
        except ValueError as exc:
            raise LLMClientError('Ollama returned a non-JSON response envelope') from exc

        message = envelope.get('message') if isinstance(envelope, dict) else None
        if not isinstance(message, dict) or 'content' not in message:
            raise LLMClientError(f'Unexpected Ollama response shape: {str(envelope)[:300]!r}')
        return _parse_llm_content(message['content'])


# ---------------------------------------------------------------------------
# Deterministic fallback (used when Ollama is unavailable)
# ---------------------------------------------------------------------------


def _evidence_lines(parsed: ParsedLogContext, limit: int = 5) -> list[str]:
    """Pull raw error-ish lines back out of the stored context windows."""
    found: list[str] = []
    for window in parsed.context_windows:
        for raw_line in window.splitlines():
            if '|' not in raw_line:
                continue
            text = raw_line.split('|', 1)[1].strip()
            lowered = text.lower()
            if any(
                marker in lowered
                for marker in ('error', 'exception', 'traceback', 'critical', 'fatal',
                               'oom', 'memoryerror', ' 5', 'panic')
            ):
                if text not in found:
                    found.append(text)
            if len(found) >= limit:
                return found
    return found


def _first_timestamp(lines: list[str]) -> str | None:
    for line in lines:
        ts, _bucket = extract_timestamp(line)
        if ts is not None:
            return ts
    return None


def build_fallback_report(parsed: ParsedLogContext) -> LLMAnalysisReport:
    """Build a rules-only report; clearly labelled as an LLM-unavailable fallback."""
    stats = parsed.stats
    five_xx = sum(c for code, c in stats.top_status_codes.items() if code.startswith('5'))
    evidence = _evidence_lines(parsed)
    incidents: list[IncidentItem] = []
    alerts: list[SecurityAlert] = []

    for entry in stats.suspicious_ips:
        ip = str(entry.get('ip', 'unknown'))
        requests = int(entry.get('request_count', 0))
        errors = int(entry.get('error_count', 0))
        alerts.append(
            SecurityAlert(
                ip=ip,
                pattern='anomalous request/error volume',
                request_count=requests,
                description=(
                    f'IP {ip} produced {requests} requests with {errors} errors '
                    f'in the analysed logs; verify whether this is an attack, '
                    f'a misconfigured client, or a retry storm.'
                ),
            )
        )

    if parsed.memory_pattern_count:
        mem_evidence = parsed.memory_evidence[:5] or evidence
        incidents.append(
            IncidentItem(
                title='Out-of-memory events detected (OOMKilled / MemoryError)',
                severity='critical',
                timestamp=_first_timestamp(mem_evidence),
                evidence=mem_evidence,
                root_cause=(
                    f'{parsed.memory_pattern_count} log line(s) match OOM/memory '
                    'patterns, which indicates the process exhausted its memory '
                    'limit (likely a leak or an undersized limit).'
                ),
                recommendation=(
                    'Inspect heap / RSS growth of the affected container or service, '
                    'raise the memory limit as a short-term measure, capture a heap '
                    'dump on OOM, and look for unbounded caches/queues in the service.'
                ),
            )
        )

    if five_xx:
        incidents.append(
            IncidentItem(
                title=f'Elevated 5xx responses ({five_xx} detected)',
                severity='critical' if five_xx >= 50 else 'high',
                timestamp=_first_timestamp(evidence),
                evidence=evidence,
                root_cause=(
                    f'Deterministic counting found {five_xx} 5xx responses '
                    f'(status codes: {stats.top_status_codes}). Correlate the spike '
                    'minutes with deploys/upstream health.'
                ),
                recommendation=(
                    'Check upstream/backend health for the spike minutes, review '
                    'recent deploys and dependency errors, and verify capacity '
                    '(the LLM was unavailable, so this cause is unconfirmed).'
                ),
            )
        )

    if alerts and not incidents:
        incidents.append(
            IncidentItem(
                title='Suspicious traffic volume from individual IPs',
                severity='medium',
                timestamp=_first_timestamp(evidence),
                evidence=evidence,
                root_cause=(
                    f'{len(alerts)} IP(s) exceeded deterministic anomaly thresholds '
                    f'(see security alerts).'
                ),
                recommendation=(
                    'Review the flagged IPs, enable rate-limiting / fail2ban-style '
                    'throttling for authentication endpoints, and check dashboards '
                    'for traffic matching these IPs.'
                ),
            )
        )

    if parsed.memory_pattern_count or five_xx >= 50:
        severity: str = 'critical'
    elif five_xx or stats.error_count >= 50:
        severity = 'high'
    elif stats.error_count or alerts:
        severity = 'medium' if stats.error_count >= 10 or alerts else 'low'
    elif stats.warning_count:
        severity = 'low'
    else:
        severity = 'healthy'

    summary = (
        '[Deterministic fallback — Ollama LLM unavailable] '
        f'Analysed {stats.total_lines} lines ({stats.detected_format}, '
        f'{stats.time_range.get("start")} .. {stats.time_range.get("end")}): '
        f'{stats.error_count} errors, {stats.warning_count} warnings, '
        f'{five_xx} 5xx responses, {parsed.memory_pattern_count} OOM/memory lines, '
        f'{len(alerts)} suspicious IP(s). '
        'Start Ollama (`ollama serve`) and pull the configured model for full '
        'LLM incident analysis.'
    )
    return LLMAnalysisReport(
        overall_severity=severity,  # type: ignore[arg-type]
        summary=summary,
        incidents=incidents,
        security_alerts=alerts,
    )
