"""Deterministic log preprocessing: the first (non-LLM) stage of the pipeline.

Responsibilities:
* auto-detect the log format (nginx / docker+systemd / generic app logs),
* compute exact metrics (counts, status codes, suspicious IPs, per-minute
  error spikes, OOM/memory patterns, time range),
* compress repetitive lines into templates with in-memory Drain3
  ``TemplateMiner`` (with per-template frequencies),
* cut context windows around critical errors / stack traces.

Everything here is synchronous CPU-bound work. Callers must run
:func:`parse_logs` off the event loop (``asyncio.to_thread``).
"""

import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from drain3 import TemplateMiner
from drain3.template_miner_config import TemplateMinerConfig

from .schemas import DetectedFormat, LogStats

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Regexes (compiled once at import time)
# ---------------------------------------------------------------------------

NGINX_RE = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+'
    r'\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
)
IP_RE = re.compile(r'\b\d{1,3}(?:\.\d{1,3}){3}\b')
ISO_TS_RE = re.compile(
    r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}'
    r'(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?'
)
NGINX_TS_RE = re.compile(r'\[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}[^\]]*\]')
SYSLOG_TS_RE = re.compile(
    r'\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)'
    r'\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b'
)
# systemd journal / syslog: "Dec 10 12:00:01 host service[123]: message"
SYSTEMD_LINE_RE = re.compile(
    r'^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+[\w.\-]+(?:\[\d+\])?:'
)
SYSTEMD_MARKERS_RE = re.compile(
    r'(Failed with result|Main process exited|Scheduled restart job|'
    r'Started [\w.\-]+|Stopped [\w.\-]+|service.*process exited)',
    re.IGNORECASE,
)

ERROR_RE = re.compile(
    r'\b(CRITICAL|FATAL|ERROR|ERR\b|Exception|Traceback|panic)\b', re.IGNORECASE
)
WARNING_RE = re.compile(r'\b(WARN|WARNING)\b', re.IGNORECASE)
CRITICAL_RE = re.compile(r'\b(CRITICAL|FATAL)\b', re.IGNORECASE)
OOM_RE = re.compile(
    r'(OOMKilled|OutOfMemoryError|MemoryError|'
    r'java\.lang\.OutOfMemoryError|'
    r'cannot allocate memory|out of memory|'
    r'Killed process \d+|memory limit|MemoryLimitExceeded|'
    r'MemoryError:|oom_reaper)',
    re.IGNORECASE,
)
AUTH_FAILURE_RE = re.compile(r'\b(401|403)\b|failed password|invalid password|'
                             r'authentication failed', re.IGNORECASE)

# Suspicious-IP thresholds (deterministic, documented in README).
SUSPICIOUS_MIN_REQUESTS = 20
SUSPICIOUS_MIN_ERRORS = 10
SUSPICIOUS_MIN_ERRORS_RATIO = 5
SUSPICIOUS_ERROR_RATIO = 0.8

MAX_CONTEXT_WINDOWS = 8
MAX_LLM_TEMPLATES = 30
MAX_LLM_EVIDENCE = 5
_EVIDENCE_MAX_CHARS = 240


# ---------------------------------------------------------------------------
# Data containers
# ---------------------------------------------------------------------------


@dataclass
class TemplateInfo:
    """One mined log template with its frequency and a concrete example."""

    template: str
    count: int
    example: str


@dataclass
class ParsedLogContext:
    """Everything the deterministic stage hands to the LLM stage."""

    stats: LogStats
    templates: list[TemplateInfo] = field(default_factory=list)
    context_windows: list[str] = field(default_factory=list)
    # minute bucket (str) -> number of error lines in that minute, desc.
    error_spikes_per_minute: dict[str, int] = field(default_factory=dict)
    memory_pattern_count: int = 0
    memory_evidence: list[str] = field(default_factory=list)
    truncated: bool = False


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------


def _try_parse_timestamp(raw: str) -> datetime | None:
    """Best-effort parse of nginx / ISO / naive timestamps to aware datetime."""
    text = raw.strip().strip('[]')
    for fmt in ('%d/%b/%Y:%H:%M:%S %z', '%d/%b/%Y:%H:%M:%S'):
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
    iso_text = text.replace('Z', '+00:00').replace(' ', 'T', 1)
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _extract_timestamp(line: str) -> tuple[str | None, str | None]:
    """Return ``(normalised_timestamp, minute_bucket)`` for a line, if any."""
    match = ISO_TS_RE.search(line) or NGINX_TS_RE.search(line) or SYSLOG_TS_RE.search(line)
    if match is None:
        return None, None
    raw = match.group(0)
    parsed = _try_parse_timestamp(raw)
    if parsed is not None:
        return parsed.isoformat(), parsed.strftime('%Y-%m-%d %H:%M')
    # Syslog timestamps carry no year; keep the raw text ("Dec 10 12:03").
    return raw, raw[:15].strip()


# Public alias for reuse by the deterministic fallback report builder.
extract_timestamp = _extract_timestamp


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------


def detect_format(lines: list[str], source_hint: str | None = None) -> DetectedFormat:
    """Classify sample lines as ``nginx`` / ``docker/systemd`` / ``generic``."""
    hint = (source_hint or '').lower()
    if 'nginx' in hint or 'access' in hint:
        return 'nginx'
    if 'docker' in hint or 'systemd' in hint or 'journal' in hint:
        return 'docker/systemd'

    sample = [line for line in lines[:200] if line.strip()]
    if not sample:
        return 'generic'

    nginx_hits = sum(1 for line in sample if NGINX_RE.match(line))
    systemd_hits = sum(
        1 for line in sample
        if SYSTEMD_LINE_RE.match(line) or SYSTEMD_MARKERS_RE.search(line)
    )
    if nginx_hits >= max(1, len(sample) // 5):
        return 'nginx'
    if systemd_hits >= max(1, len(sample) // 5):
        return 'docker/systemd'
    return 'generic'


# ---------------------------------------------------------------------------
# Template mining (drain3, with a simple normalising fallback)
# ---------------------------------------------------------------------------

_FALLBACK_SUBS: list[tuple[re.Pattern[str], str]] = [
    (ISO_TS_RE, '<*>'),
    (NGINX_TS_RE, '<*>'),
    (SYSLOG_TS_RE, '<*>'),
    (IP_RE, '<*>'),
    (re.compile(r'\b[0-9a-fA-F]{8,}\b'), '<*>'),
    (re.compile(r'\b\d+(?:\.\d+)?\b'), '<*>'),
]


def _normalise_template(line: str) -> str:
    text = line
    for pattern, repl in _FALLBACK_SUBS:
        text = pattern.sub(repl, text)
    return text.strip()


def _mine_templates(lines: list[str]) -> list[TemplateInfo]:
    """Compress lines into templates via Drain3 (fallback: normalisation)."""
    non_empty = [line.strip() for line in lines if line.strip()]
    if not non_empty:
        return []

    try:
        config = TemplateMinerConfig()
        # 0.6 keeps distinct request shapes (e.g. GET 200 vs POST 401) in
        # separate templates while still grouping lines that differ only
        # in parameter values (ids, numbers, timestamps).
        config.drain_sim_th = 0.6
        config.drain_max_clusters = 5000
        miner = TemplateMiner(config=config)
    except Exception:  # pragma: no cover - defensive, drain3 is a hard dep
        logger.warning('drain3 TemplateMiner unavailable, using fallback', exc_info=True)
        miner = None

    if miner is None:  # pragma: no cover - defensive fallback path
        counter: Counter[str] = Counter()
        examples: dict[str, str] = {}
        for line in non_empty:
            template = _normalise_template(line)
            counter[template] += 1
            examples.setdefault(template, line)
        return [
            TemplateInfo(template=t, count=c, example=examples[t])
            for t, c in counter.most_common()
        ]

    # cluster_id -> [latest template, latest cluster_size, first example]
    clusters: dict[int, list[Any]] = {}
    for line in non_empty:
        result = miner.add_log_message(line)
        if not isinstance(result, dict):
            continue
        cluster_id = result.get('cluster_id')
        template = result.get('template_mined')
        size = result.get('cluster_size')
        if not isinstance(cluster_id, int) or not isinstance(template, str):
            continue
        entry = clusters.setdefault(cluster_id, [template, 0, line])
        entry[0] = template
        entry[1] = size if isinstance(size, int) else entry[1] + 1

    templates = [
        TemplateInfo(template=str(t), count=int(c), example=str(ex))
        for t, c, ex in clusters.values()
    ]
    templates.sort(key=lambda item: (-item.count, item.template))
    return templates


# ---------------------------------------------------------------------------
# Context windows
# ---------------------------------------------------------------------------


def _is_error_line(line: str, status: str | None) -> bool:
    if ERROR_RE.search(line) or OOM_RE.search(line):
        return True
    return status is not None and status.startswith('5')


def _candidate_priority(line: str, status: str | None) -> int | None:
    """Lower = more severe. ``None`` = not a context-window anchor."""
    if OOM_RE.search(line):
        return 0
    if CRITICAL_RE.search(line):
        return 1
    if re.search(r'Traceback|Exception|panic', line, re.IGNORECASE):
        return 2
    if ERROR_RE.search(line):
        return 3
    if status is not None and status.startswith('5'):
        return 4
    return None


def _build_context_windows(
    lines: list[str],
    candidates: list[tuple[int, int]],
    window: int,
) -> list[str]:
    """Merge-seek up to ``MAX_CONTEXT_WINDOWS`` windows around bad lines."""
    if not candidates:
        return []
    ordered = sorted(candidates)  # by (priority, index)
    selected: list[tuple[int, int]] = []
    for _priority, idx in ordered:
        start = max(0, idx - window)
        end = min(len(lines), idx + window + 1)
        if any(start < sel_end and end > sel_start for sel_start, sel_end in selected):
            continue
        selected.append((start, end))
        if len(selected) >= MAX_CONTEXT_WINDOWS:
            break
    selected.sort()

    windows: list[str] = []
    for start, end in selected:
        body = '\n'.join(f'{i + 1}| {lines[i]}' for i in range(start, end))
        windows.append(f'--- context lines {start + 1}-{end} ---\n{body}')
    return windows


# ---------------------------------------------------------------------------
# Main entry point (synchronous, CPU-bound: run via asyncio.to_thread)
# ---------------------------------------------------------------------------


def parse_logs(
    raw_logs: str,
    *,
    source_hint: str | None = None,
    max_lines: int = 50000,
    context_window: int = 8,
) -> ParsedLogContext:
    """Parse raw log text into deterministic stats + a compact LLM context.

    If ``raw_logs`` exceeds ``max_lines``, the head half and tail half are
    kept (both the beginning and the most recent lines stay analysable)
    and ``truncated`` is set on the result. ``stats.total_lines`` always
    reflects the original number of lines.
    """
    all_lines = raw_logs.splitlines()
    total_lines = len(all_lines)

    truncated = total_lines > max_lines
    if truncated:
        head = max_lines // 2
        tail = max_lines - head
        lines = all_lines[:head] + all_lines[-tail:]
    else:
        lines = all_lines

    detected_format = detect_format(lines, source_hint)

    error_count = 0
    warning_count = 0
    status_counter: Counter[str] = Counter()
    ip_total: Counter[str] = Counter()
    ip_errors: Counter[str] = Counter()
    error_spikes: Counter[str] = Counter()
    memory_pattern_count = 0
    memory_evidence: list[str] = []
    candidates: list[tuple[int, int]] = []
    first_ts: str | None = None
    last_ts: str | None = None

    for idx, line in enumerate(lines):
        if not line.strip():
            continue

        normalised_ts, minute_bucket = _extract_timestamp(line)
        if normalised_ts is not None:
            if first_ts is None:
                first_ts = normalised_ts
            last_ts = normalised_ts

        nginx_match = NGINX_RE.match(line)
        status: str | None = nginx_match.group('status') if nginx_match else None
        ip: str | None = nginx_match.group('ip') if nginx_match else None
        if ip is None:
            ip_match = IP_RE.search(line)
            ip = ip_match.group(0) if ip_match else None

        is_error = _is_error_line(line, status)
        is_warning = bool(WARNING_RE.search(line))

        if ERROR_RE.search(line) or (status is not None and status.startswith('5')):
            error_count += 1
        if is_warning:
            warning_count += 1

        if status is not None:
            status_counter[status] += 1

        if ip is not None:
            ip_total[ip] += 1
            if is_error or AUTH_FAILURE_RE.search(line) or (
                status is not None and status.startswith('4')
            ):
                ip_errors[ip] += 1

        if is_error and minute_bucket is not None:
            error_spikes[minute_bucket] += 1

        if OOM_RE.search(line):
            memory_pattern_count += 1
            if len(memory_evidence) < 20:
                memory_evidence.append(line.strip())

        priority = _candidate_priority(line, status)
        if priority is not None:
            candidates.append((priority, idx))

    suspicious_ips: list[dict[str, Any]] = []
    for ip, total in ip_total.items():
        errors = ip_errors.get(ip, 0)
        rate = (errors / total) if total else 0.0
        if (
            total >= SUSPICIOUS_MIN_REQUESTS
            or errors >= SUSPICIOUS_MIN_ERRORS
            or (errors >= SUSPICIOUS_MIN_ERRORS_RATIO and rate >= SUSPICIOUS_ERROR_RATIO)
        ):
            suspicious_ips.append(
                {
                    'ip': ip,
                    'request_count': total,
                    'error_count': errors,
                    'error_rate': round(rate, 3),
                }
            )
    suspicious_ips.sort(
        key=lambda item: (-int(item['error_count']), -int(item['request_count']), str(item['ip']))
    )

    stats = LogStats(
        total_lines=total_lines,
        error_count=error_count,
        warning_count=warning_count,
        detected_format=detected_format,
        time_range={'start': first_ts, 'end': last_ts},
        top_status_codes=dict(sorted(status_counter.items())),
        suspicious_ips=suspicious_ips[:20],
    )

    return ParsedLogContext(
        stats=stats,
        templates=_mine_templates(lines),
        context_windows=_build_context_windows(lines, candidates, context_window),
        error_spikes_per_minute=dict(error_spikes.most_common(20)),
        memory_pattern_count=memory_pattern_count,
        memory_evidence=memory_evidence,
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# Compact representation for the LLM prompt
# ---------------------------------------------------------------------------


def _shorten(text: str, limit: int = _EVIDENCE_MAX_CHARS) -> str:
    flat = ' '.join(text.split())
    return flat if len(flat) <= limit else flat[:limit] + '…'


def build_llm_context(parsed: ParsedLogContext) -> str:
    """Render the deterministic stage output as a compact LLM prompt body."""
    stats = parsed.stats
    parts: list[str] = [
        '=== Deterministic log statistics (authoritative, do not recompute) ===',
        stats.model_dump_json(),
    ]
    if parsed.truncated:
        parts.append(
            f'NOTE: input exceeded the line cap; head+tail slices were analysed '
            f'(original total_lines={stats.total_lines}).'
        )

    if parsed.error_spikes_per_minute:
        spikes = ', '.join(
            f'{minute}: {count} errors'
            for minute, count in list(parsed.error_spikes_per_minute.items())[:10]
        )
        parts.append(f'=== Error spikes per minute (top) ===\n{spikes}')

    if parsed.memory_pattern_count:
        evidence = '\n'.join(
            f'- {_shorten(line)}'
            for line in parsed.memory_evidence[:MAX_LLM_EVIDENCE]
        )
        parts.append(
            f'=== Memory / OOM patterns: {parsed.memory_pattern_count} '
            f'matching lines ===\n{evidence}'
        )

    if parsed.templates:
        template_lines = '\n'.join(
            f'- [{item.count}x] {_shorten(item.template, 300)} '
            f'(e.g. {_shorten(item.example)})'
            for item in parsed.templates[:MAX_LLM_TEMPLATES]
        )
        parts.append(
            f'=== Compressed log templates (top {MAX_LLM_TEMPLATES} '
            f'by frequency) ===\n{template_lines}'
        )

    if parsed.context_windows:
        parts.append(
            '=== Context windows around critical errors '
            '(line numbers are 1-based within the analysed log) ===\n'
            + '\n\n'.join(parsed.context_windows)
        )

    if not parsed.context_windows and not parsed.templates:
        parts.append('No error lines, templates or context windows were found in the input.')

    return '\n\n'.join(parts)
