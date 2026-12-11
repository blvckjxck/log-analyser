"""Pydantic v2 schemas for log statistics, reports and API requests."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
OverallSeverity = Literal["healthy", "low", "medium", "high", "critical"]
DetectedFormat = Literal["nginx", "docker/systemd", "generic"]


class LogStats(BaseModel):
    """Deterministic (non-LLM) metrics computed from the raw logs."""

    model_config = ConfigDict(extra="ignore")

    total_lines: int = 0
    error_count: int = 0
    warning_count: int = 0
    detected_format: DetectedFormat = "generic"
    # {"start": <first timestamp or None>, "end": <last timestamp or None>}
    time_range: dict[str, str | None] = Field(default_factory=dict)
    top_status_codes: dict[str, int] = Field(default_factory=dict)
    # Each entry: {"ip": str, "request_count": int, "error_count": int,
    #              "error_rate": float}
    suspicious_ips: list[dict[str, Any]] = Field(default_factory=list)


class IncidentItem(BaseModel):
    """A single diagnosed incident with quoted evidence from the logs."""

    model_config = ConfigDict(extra="ignore")

    title: str
    severity: Severity
    timestamp: str | None = None
    evidence: list[str] = Field(default_factory=list)
    root_cause: str = ""
    recommendation: str = ""


class SecurityAlert(BaseModel):
    """A suspicious IP / behaviour pattern detected in the logs."""

    model_config = ConfigDict(extra="ignore")

    ip: str
    pattern: str
    request_count: int = 0
    description: str = ""


class LLMAnalysisReport(BaseModel):
    """LLM-generated part of the report (sent to Ollama as JSON schema).

    ``AnalysisReport`` adds the deterministic ``stats`` computed in Python,
    so the model never has to count lines or invent numbers.
    """

    model_config = ConfigDict(extra="ignore")

    overall_severity: OverallSeverity
    summary: str = ""
    incidents: list[IncidentItem] = Field(default_factory=list)
    security_alerts: list[SecurityAlert] = Field(default_factory=list)


class AnalysisReport(BaseModel):
    """Final API response: LLM analysis merged with deterministic stats."""

    model_config = ConfigDict(extra="ignore")

    overall_severity: OverallSeverity
    summary: str = ""
    incidents: list[IncidentItem] = Field(default_factory=list)
    security_alerts: list[SecurityAlert] = Field(default_factory=list)
    stats: LogStats


class TextAnalyzeRequest(BaseModel):
    """Request body for ``POST /analyze/text``."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    raw_logs: str = Field(min_length=1, description="Raw log text to analyze")
    source_hint: str | None = Field(
        default=None,
        description="Optional hint about the source, e.g. 'nginx access log'",
    )
