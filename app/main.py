"""FastAPI application: hybrid deterministic + LLM log analysis API.

Pipeline per request:
1. ``asyncio.to_thread(parse_logs, ...)`` — CPU-bound deterministic stage
   (stats, Drain3 template compression, context windows) off the event loop.
2. ``OllamaClient.analyze(...)`` — async LLM call with Structured Outputs.
3. Merge LLM incidents/alerts with the deterministic ``LogStats``.
4. If Ollama is unavailable, fall back to a rules-only report (labelled in
   the summary) instead of failing the request.
"""

import asyncio
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse

from .config import Settings, get_settings
from .llm_client import LLMClientError, OllamaClient, build_fallback_report
from .log_parser import build_llm_context, parse_logs
from .schemas import AnalysisReport, TextAnalyzeRequest

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / 'static'
INDEX_FILE = STATIC_DIR / 'index.html'

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB upload cap for /analyze/file
ALLOWED_SUFFIXES = {'.log', '.txt'}


# ---------------------------------------------------------------------------
# Structured JSON logging
# ---------------------------------------------------------------------------


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON, keeping pipeline timings."""

    _EXTRA_FIELDS = (
        'parse_time_ms',
        'llm_time_ms',
        'total_lines',
        'detected_format',
        'overall_severity',
        'llm_error',
        'endpoint',
    )

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
        }
        for field_name in self._EXTRA_FIELDS:
            if hasattr(record, field_name):
                payload[field_name] = getattr(record, field_name)
        if record.exc_info:
            payload['exception'] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def setup_logging(level: str = 'INFO') -> None:
    """Configure root logging to emit structured JSON to stdout."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level.upper())


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------


def get_settings_dep() -> Settings:
    return get_settings()


def get_llm_client(settings: Annotated[Settings, Depends(get_settings_dep)]) -> OllamaClient:
    return OllamaClient(settings)


# ---------------------------------------------------------------------------
# Core pipeline
# ---------------------------------------------------------------------------


async def analyze_logs(
    raw_logs: str,
    *,
    source_hint: str | None,
    settings: Settings,
    llm_client: OllamaClient,
    endpoint: str,
) -> AnalysisReport:
    """Run deterministic preprocessing, then LLM analysis (with fallback)."""
    if not raw_logs.strip():
        raise HTTPException(status_code=400, detail='Logs are empty')

    parse_start = time.perf_counter()
    parsed = await asyncio.to_thread(
        parse_logs,
        raw_logs,
        source_hint=source_hint,
        max_lines=settings.MAX_LOG_LINES,
        context_window=settings.CONTEXT_WINDOW_LINES,
    )
    parse_time_ms = round((time.perf_counter() - parse_start) * 1000, 2)

    compact_context = build_llm_context(parsed)

    llm_start = time.perf_counter()
    llm_error: str | None = None
    try:
        llm_report = await llm_client.analyze(compact_context)
    except LLMClientError as exc:
        llm_error = str(exc)[:300]
        logger.warning(
            'llm_unavailable_using_fallback',
            extra={'llm_error': llm_error, 'endpoint': endpoint},
        )
        llm_report = build_fallback_report(parsed)
    llm_time_ms = round((time.perf_counter() - llm_start) * 1000, 2)

    report = AnalysisReport(
        overall_severity=llm_report.overall_severity,
        summary=llm_report.summary,
        incidents=llm_report.incidents,
        security_alerts=llm_report.security_alerts,
        stats=parsed.stats,
    )
    logger.info(
        'analysis_completed',
        extra={
            'parse_time_ms': parse_time_ms,
            'llm_time_ms': llm_time_ms,
            'total_lines': parsed.stats.total_lines,
            'detected_format': parsed.stats.detected_format,
            'overall_severity': report.overall_severity,
            'endpoint': endpoint,
            **({'llm_error': llm_error} if llm_error else {}),
        },
    )
    return report


# ---------------------------------------------------------------------------
# App & routes
# ---------------------------------------------------------------------------

setup_logging(get_settings().LOG_LEVEL)

app = FastAPI(
    title='AI Log Analyzer',
    description=(
        'Hybrid log diagnostics: deterministic Python preprocessing '
        '(metrics + Drain3 template compression) followed by LLM analysis '
        'via a local Ollama model with Structured Outputs.'
    ),
    version='0.1.0',
)


@app.get('/', include_in_schema=False)
async def index() -> FileResponse:
    """Serve the single-page web UI."""
    if not INDEX_FILE.is_file():  # pragma: no cover - static asset shipped with app
        raise HTTPException(status_code=500, detail='Web UI is not available')
    return FileResponse(INDEX_FILE, media_type='text/html')


@app.get('/health')
async def health(
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> dict[str, str]:
    """Liveness probe (does not call Ollama)."""
    return {
        'status': 'ok',
        'model': settings.LLM_MODEL,
        'ollama_base_url': settings.OLLAMA_BASE_URL,
        'version': app.version,
    }


@app.post('/analyze/text', response_model=AnalysisReport)
async def analyze_text(
    request: TextAnalyzeRequest,
    settings: Annotated[Settings, Depends(get_settings_dep)],
    llm_client: Annotated[OllamaClient, Depends(get_llm_client)],
) -> AnalysisReport:
    """Analyze raw log text supplied in the JSON body."""
    return await analyze_logs(
        request.raw_logs,
        source_hint=request.source_hint,
        settings=settings,
        llm_client=llm_client,
        endpoint='/analyze/text',
    )


@app.post('/analyze/file', response_model=AnalysisReport)
async def analyze_file(
    settings: Annotated[Settings, Depends(get_settings_dep)],
    llm_client: Annotated[OllamaClient, Depends(get_llm_client)],
    file: Annotated[UploadFile, File(description='Log file (.log / .txt)')],
) -> AnalysisReport:
    """Analyze an uploaded ``.log``/``.txt`` file."""
    filename = file.filename or ''
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        raise HTTPException(
            status_code=400,
            detail=f'Unsupported file type {suffix or "(none)"!r}: upload a .log or .txt file',
        )
    body = await file.read()
    if len(body) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail='Uploaded file is too large (max 10 MiB)')
    raw_logs = body.decode('utf-8', errors='replace')
    return await analyze_logs(
        raw_logs,
        source_hint=filename,
        settings=settings,
        llm_client=llm_client,
        endpoint='/analyze/file',
    )


if __name__ == '__main__':  # pragma: no cover
    import uvicorn

    uvicorn.run('app.main:app', host='0.0.0.0', port=8000)
