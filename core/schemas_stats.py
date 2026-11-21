"""Validation schemas for Phase 7 dashboard statistics endpoints."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

SeverityFilter = Literal["low", "medium", "high", "critical"]


class StatsQuery(BaseModel):
    """Common filters accepted by every /api/v1/stats endpoint."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    range_minutes: int = Field(default=1440, ge=5, le=10080)
    severity: SeverityFilter | None = None
    attack_type: str | None = Field(default=None, max_length=64)
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=100)


class ReportRequest(StatsQuery):
    """On-demand report generation request."""

    format: Literal["csv", "pdf"] = "csv"
    title: str = Field(default="AI-IDS/IPS Security Report", max_length=120)


class ReportScheduleCreate(BaseModel):
    """Scheduled report definition. Persisted as non-secret JSON metadata."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=80)
    interval_minutes: int = Field(ge=5, le=10080)
    format: Literal["csv", "pdf"] = "csv"
    filters: StatsQuery = Field(default_factory=StatsQuery)
    enabled: bool = True
