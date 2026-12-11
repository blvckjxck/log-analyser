# AI Log Analyzer

An async **FastAPI** service for automatic log diagnostics (nginx, Docker logs,
systemd journal, generic application logs and stack traces) powered by a
**local Ollama LLM**. Send it a log file or raw log text and get back a
structured incident report: severity, quoted evidence, root cause,
recommendations and security alerts.

**Key design principle — hybrid pipeline.** Deterministic Python code does all
counting first (metrics, template compression, context extraction); the LLM
only *interprets* those facts afterwards with Structured Outputs. No
embeddings, no vector database: they are unnecessary for a single log dump,
they add infrastructure cost, and they make numbers non-deterministic.

## Features

- 📁 Upload `.log`/`.txt` files or paste raw log text (stdin pipes welcome)
- 🌐 Auto-detection: nginx access logs, Docker/systemd journal, generic app logs
- 📊 Exact deterministic metrics: status codes (4xx/5xx), error/warning counts,
  time range, per-minute error spikes, suspicious IPs, OOM/memory patterns
- 🗜️ Drain3 template mining compresses thousands of repeated lines into a
  handful of frequency-annotated templates that fit easily in the LLM context
- ✂️ Context windows (±8 lines) around OOM events, critical errors, exception
  tracebacks and 5xx bursts — stack traces survive compression intact
- 🤖 Ollama `/api/chat` with **Structured Outputs** (Pydantic JSON schema in
  the `format` field), temperature 0, defensive response parsing
- 🛟 Graceful degradation: if Ollama is down, a clearly-labelled
  deterministic fallback report is returned instead of an error
- 🖥️ Dark-mode web UI with one-click demo logs, incident cards and stats panel
- 📝 Structured JSON logging with parse time / LLM inference time per request

## Architecture

```mermaid
flowchart LR
    subgraph Client
        UI[Web UI / curl / pipe]
    end
    subgraph API["FastAPI (async)"]
        EP["POST /analyze/text<br/>POST /analyze/file"]
        STAGE1["Stage 1 · deterministic (asyncio.to_thread)<br/>format detect · metrics · IP/spike/OOM<br/>Drain3 templates · context windows"]
        CTX["Compact context<br/>stats JSON + top templates<br/>+ spikes + windows"]
        STAGE2["Stage 2 · LLM (httpx.AsyncClient)<br/>Ollama /api/chat · format=JSON schema<br/>temperature=0 · timeout 120s"]
        MERGE["Merge LLM incidents/alerts<br/>+ deterministic LogStats"]
        FB["Fallback rules report<br/>(only if Ollama unavailable)"]
    end
    OLLAMA[("Local Ollama<br/>qwen4:35b-a3b-q4_K_M")]
    UI --> EP --> STAGE1 --> CTX --> STAGE2 --> MERGE --> UI
    STAGE2 -->|LLMClientError| FB --> MERGE
    STAGE2 --> OLLAMA
```

1. **Deterministic preprocessing** (`app/log_parser.py`, run off the event loop
   via `asyncio.to_thread`):
   - format detection by sample heuristics (+ optional `source_hint`),
   - exact counters: total/error/warning lines, HTTP status codes, first/last
     timestamp (nginx, ISO-8601 and syslog formats), error spikes per minute,
   - suspicious IPs: ≥20 requests, or ≥10 errors, or ≥5 errors with ≥80%
     error rate (401/403s and auth failures count as IP errors),
   - OOM/memory patterns: `OOMKilled`, `MemoryError`, `OutOfMemoryError`,
     `Killed process …`, `cannot allocate memory`, `memory limit`, …,
   - **Drain3 `TemplateMiner`** groups lines into templates with frequencies
     (`GET /index <*> [<*>x]`) — 50k repetitive lines become ~30 template lines,
   - context windows around the most severe lines (priority: OOM → CRITICAL/
     FATAL → traceback/exception → ERROR → 5xx), up to 8 merged windows.
2. **LLM analysis** (`app/llm_client.py`): the compact context (stats JSON +
   top-30 templates + top-10 spike minutes + OOM evidence + context windows)
   is sent to Ollama with `format` set to the `LLMAnalysisReport` JSON schema.
   The system prompt forbids inventing timestamps/IPs/errors and requires
   verbatim evidence quotes. Replies are parsed defensively (dict, JSON
   string, or JSON embedded in prose) and re-validated with Pydantic.
3. **Merge** (`app/main.py`): LLM incidents/security alerts are combined with
   the authoritative `LogStats`; the numbers are never the LLM's.

## Project structure

```
app/
├── main.py            # FastAPI app, JSON logging, routes, pipeline wiring
├── config.py          # pydantic-settings (OLLAMA_BASE_URL, LLM_MODEL, …)
├── schemas.py         # LogStats, IncidentItem, SecurityAlert,
│                      # AnalysisReport, LLMAnalysisReport, TextAnalyzeRequest
├── log_parser.py      # deterministic stage: metrics, Drain3, context windows
├── llm_client.py      # async Ollama client (Structured Outputs) + fallback
└── static/
    └── index.html     # dark-mode UI (vanilla HTML/CSS/JS), demo logs
tests/test_api.py      # pytest + httpx, Ollama mocked via MockTransport
Dockerfile             # python:3.12-slim, non-root user, healthcheck
docker-compose.yml     # port 8000, host.docker.internal → host Ollama
.github/workflows/ci.yml
pyproject.toml  requirements.txt  .env.example
```

## Prerequisites

- **Python 3.12+**
- **Ollama** running locally: <https://ollama.com>

```bash
ollama serve                                   # if not already running as a service
ollama pull qwen4:35b-a3b-q4_K_M               # default LLM_MODEL (adjustable)
```

## Quick start (local)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   ·   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env        # Windows: copy .env.example .env
uvicorn app.main:app --reload --port 8000
```

Open <http://localhost:8000> for the web UI, <http://localhost:8000/docs> for
Swagger/OpenAPI, or check <http://localhost:8000/health>.

> No Ollama yet? The service still answers: analysis counters work and the
> report carries a marked deterministic fallback (see the `summary` field and
> the `llm_error` entry in the JSON server logs).

## Quick start (Docker Compose)

Ollama stays on the **host**; the container reaches it via
`host.docker.internal` (`extra_hosts: ["host.docker.internal:host-gateway"]`):

```bash
docker compose up --build
curl http://localhost:8000/health
```

## Web UI demos

The index page has two input tabs (**file upload** / **raw text**) and three
one-click demo buttons that fill the text form with realistic generated logs:

- **🌐 Nginx 503 Spike & Brute-force** — normal traffic, 32 failed logins from
  one IP, then a 502/503 burst on `/api/checkout`,
- **🐳 Docker OOM Memory Leak** — heap climbing to `MemoryError`/`OOMKilled`
  (exit 137) with a Python traceback, twice,
- **⚙️ Systemd Service Crash Loop** — journal lines: DB connection refused →
  process exit → `Failed with result 'exit-code'` → scheduled restarts.

Click a demo, then **Analyze text**.

## API usage

### Health

```bash
curl http://localhost:8000/health
```

### Analyze pasted text (JSON)

```bash
curl -s -X POST http://localhost:8000/analyze/text \
  -H 'Content-Type: application/json' \
  -d '{"raw_logs": "2026-10-11T10:41:53Z worker-1 | ERROR MemoryError: cannot allocate memory\n…", "source_hint": "docker logs worker-1"}' \
  | jq .
```

### Analyze a file upload

```bash
curl -s -X POST http://localhost:8000/analyze/file \
  -F file=@/var/log/nginx/error.log | jq .
```

Only `.log`/`.txt` files up to 10 MiB are accepted (others → `400`/`413`).

### Pipe container logs straight in (no files involved)

```bash
docker logs my-container --since 1h 2>&1 \
  | python -c 'import json,sys; print(json.dumps({"raw_logs": sys.stdin.read(), "source_hint": "docker logs my-container"}))' \
  | curl -s -X POST http://localhost:8000/analyze/text \
      -H 'Content-Type: application/json' --data-binary @- \
  | jq .
```

Same idea for the systemd journal:

```bash
journalctl -u nginx --since "1 hour ago" --no-pager \
  | python -c 'import json,sys; print(json.dumps({"raw_logs": sys.stdin.read(), "source_hint": "systemd journal nginx"}))' \
  | curl -s -X POST http://localhost:8000/analyze/text \
      -H 'Content-Type: application/json' --data-binary @- \
  | jq .
```

Windows PowerShell equivalent of the pipe:

```powershell
docker logs my-container --since 1h 2>&1 |
  ForEach-Object { $_ } |
  Out-String |
  ForEach-Object { @{ raw_logs = $_; source_hint = "docker logs my-container" } | ConvertTo-Json } |
  Invoke-RestMethod -Method Post -Uri http://localhost:8000/analyze/text -ContentType application/json
```

### Example response (abbreviated)

```json
{
  "overall_severity": "critical",
  "summary": "OOMKilled twice after heap growth; …",
  "incidents": [
    {
      "title": "Out-of-memory events detected (OOMKilled / MemoryError)",
      "severity": "critical",
      "timestamp": "2026-10-11T10:41:53+00:00",
      "evidence": ["2026-10-11T10:41:53Z worker-1 | ERROR MemoryError: Unable to allocate …"],
      "root_cause": "Heap grew unboundedly (…) cache shard allocation failed …",
      "recommendation": "Raise memory limit short-term; find the unbounded cache …"
    }
  ],
  "security_alerts": [],
  "stats": {
    "total_lines": 24,
    "error_count": 4,
    "warning_count": 1,
    "detected_format": "docker/systemd",
    "time_range": {"start": "2026-10-11T10:41:03+00:00", "end": "2026-10-11T10:41:58+00:00"},
    "top_status_codes": {},
    "suspicious_ips": []
  }
}
```

### Endpoints

| Method | Path             | Description                                  |
|--------|------------------|----------------------------------------------|
| GET    | `/`              | Web UI (`app/static/index.html`)             |
| GET    | `/health`        | Liveness probe (does not call Ollama)        |
| POST   | `/analyze/text`  | JSON `{raw_logs, source_hint?}` → report     |
| POST   | `/analyze/file`  | Multipart upload `.log`/`.txt` → report      |
| GET    | `/docs`          | Swagger UI (FastAPI built-in)                |

## Configuration

All settings come from the environment / `.env` (`app/config.py`):

| Variable                | Default                          | Meaning                                   |
|-------------------------|----------------------------------|-------------------------------------------|
| `OLLAMA_BASE_URL`       | `http://localhost:11434`         | Ollama server (Docker: `http://host.docker.internal:11434`) |
| `LLM_MODEL`             | `qwen4:35b-a3b-q4_K_M`           | Model pulled in Ollama                    |
| `OLLAMA_TIMEOUT`        | `120.0`                          | Seconds to wait for one LLM reply         |
| `MAX_LOG_LINES`         | `50000`                          | Cap for the deterministic stage; excess logs keep head+tail halves (`truncated` note in prompt) |
| `CONTEXT_WINDOW_LINES`  | `8`                              | Lines of context kept around critical errors |
| `LOG_LEVEL`             | `INFO`                           | Python logging level                      |

## Development

```bash
ruff check .                                   # lint (line length 100, py312)
python -m compileall -q app tests              # byte-compile sanity check
pytest -q                                      # tests — Ollama is mocked, no server/model needed
```

Tests (`tests/test_api.py`) cover: `/health`, nginx/systemd detection and
exact metrics, suspicious-IP detection, Drain3 template compression counts,
OOM context windows, compact-context size, LLM response parsing edge cases,
fallback reporting, and both `/analyze/text` and `/analyze/file` end-to-end
(including assertions that the Ollama request carries the Structured Output
schema without a `stats` field). CI (`.github/workflows/ci.yml`) runs
`ruff check` + compileall + `pytest` on every push/PR.

Server logs are single-line JSON and include per-request fields
`parse_time_ms`, `llm_time_ms`, `total_lines`, `detected_format`,
`overall_severity`, `endpoint` and (on fallback) `llm_error`:

```json
{"timestamp": "2026-10-11T10:42:01+00:00", "level": "INFO", "logger": "app.main", "message": "analysis_completed", "parse_time_ms": 41.2, "llm_time_ms": 18340.5, "total_lines": 1200, "detected_format": "nginx", "overall_severity": "high", "endpoint": "/analyze/file"}
```

## Limitations & production notes

- Single-process demo service: **no authentication or rate limiting** — put it
  behind a reverse proxy with auth before exposing it beyond localhost.
  Logs may contain secrets; treat reports/evidence quotes accordingly.
- Drain3 runs in-memory per request; very large inputs are capped by
  `MAX_LOG_LINES` (head+tail sampling) and the 10 MiB upload limit.
- Syslog timestamps have no year/timezone — their raw text is preserved.
- Analysis quality depends on the local model; deterministic stats remain
  exact regardless of model behaviour.
- Troubleshooting: connection refused/timeout/model-not-found from Ollama →
  check `ollama serve`, `ollama list`, `OLLAMA_BASE_URL`/`LLM_MODEL`, and the
  `llm_error` field in JSON logs. Until fixed, the labelled fallback report
  is returned with HTTP 200.

## License

MIT
