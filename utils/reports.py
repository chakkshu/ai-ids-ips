"""bounded CSV/PDF report generation and file-backed schedules."""

from __future__ import annotations

import csv
import io
import json
import os
import re
from datetime import UTC, datetime, timedelta
from html import escape as xml_escape
from pathlib import Path
from typing import Any

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from core.schemas_stats import ReportRequest, ReportScheduleCreate, StatsQuery
from services.analytics import report_data

DEFAULT_REPORT_DIR = Path("artifacts/reports")
MAX_ROWS = 1000
MAX_REPORT_BYTES = 2 * 1024 * 1024
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def report_dir() -> Path:
    configured = os.environ.get("AI_IDS_REPORT_DIR")
    return Path(configured) if configured else DEFAULT_REPORT_DIR


def _schedule_path() -> Path:
    return report_dir() / "schedules.json"


def csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection without hiding data."""

    text = "" if value is None else str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def pdf_safe(value: Any) -> str:
    """Escape markup for ReportLab Paragraph flowables."""

    return xml_escape(csv_safe(value), quote=False)


def _flatten(data: dict[str, Any]) -> tuple[list[str], list[list[str]]]:
    header = ["section", "key", "value"]
    rows: list[list[str]] = []

    for key, value in data["kpis"].items():
        rows.append(["kpi", key, str(value)])
    for section in ("attacks_by_type", "top_ips", "top_ports"):
        for item in data[section]:
            key = next(v for k, v in item.items() if k != "count")
            rows.append([section, str(key), str(item["count"])])
    for item in data["detections"]:
        rows.append(
            [
                "detection",
                item["predicted_label"],
                f"{item['src_ip']}->{item['dst_ip']}:{item['dst_port']}",
            ]
        )
    return header, rows[:MAX_ROWS]


def generate_csv(data: dict[str, Any], title: str) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    header, rows = _flatten(data)
    writer.writerow([csv_safe(title)])
    writer.writerow([csv_safe("Generated"), csv_safe(datetime.now(UTC).isoformat())])
    writer.writerow([])
    writer.writerow([csv_safe(col) for col in header])
    for row in rows:
        writer.writerow([csv_safe(value) for value in row])
    encoded = buffer.getvalue().encode("utf-8")
    if len(encoded) > MAX_REPORT_BYTES:
        raise ValueError("report exceeds the configured size limit")
    return encoded


def generate_pdf(data: dict[str, Any], title: str) -> bytes:
    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title=re.sub(r"<[^>]*>", "", str(title)).strip()[:120],
        author="AI-IDS/IPS",
        maxPasses=1,
    )
    styles = getSampleStyleSheet()
    story: list[Any] = [
        Paragraph(pdf_safe(title), styles["Title"]),
        Paragraph(
            pdf_safe(f"Generated {datetime.now(UTC).isoformat()}"),
            styles["Normal"],
        ),
        Spacer(1, 12),
    ]

    summary_rows = [["Metric", "Value"]] + [
        [csv_safe(key), csv_safe(value)] for key, value in data["kpis"].items()
    ]
    summary = Table(summary_rows, hAlign="LEFT")
    summary.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), "#0d1117"),
                ("TEXTCOLOR", (0, 0), (-1, 0), "#ffffff"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.extend([summary, Spacer(1, 12)])

    _, rows = _flatten(data)
    for row in rows:
        story.append(
            Paragraph(" | ".join(pdf_safe(v) for v in row), styles["BodyText"])
        )
        if len(story) > MAX_ROWS:
            break

    document.build(story)
    encoded = buffer.getvalue()
    if len(encoded) > MAX_REPORT_BYTES:
        raise ValueError("report exceeds the configured size limit")
    return encoded


def generate_report(
    db: Session,
    request: ReportRequest,
) -> tuple[bytes, str]:
    data = report_data(
        db, StatsQuery(**request.model_dump(exclude={"format", "title"}))
    )
    if request.format == "csv":
        return generate_csv(data, request.title), "text/csv"
    return generate_pdf(data, request.title), "application/pdf"


def list_schedules() -> list[dict[str, Any]]:
    path = _schedule_path()
    if not path.exists():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return payload if isinstance(payload, list) else []


def save_schedule(schedule: ReportScheduleCreate) -> dict[str, Any]:
    path = _schedule_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    schedules = list_schedules()
    entry = {
        **schedule.model_dump(mode="json"),
        "id": f"schedule-{len(schedules) + 1}",
        "created_at": datetime.now(UTC).isoformat(),
        "last_run_at": None,
    }
    schedules.append(entry)
    path.write_text(json.dumps(schedules, indent=2), encoding="utf-8")
    return entry


def run_due_schedules(db: Session) -> list[dict[str, Any]]:
    """Generate one report for each enabled interval that is due."""

    generated: list[dict[str, Any]] = []
    now = datetime.now(UTC)
    schedules = list_schedules()
    for schedule in schedules:
        if not schedule.get("enabled"):
            continue
        last = schedule.get("last_run_at")
        due = True
        if last:
            try:
                due = now - datetime.fromisoformat(last) >= timedelta(
                    minutes=int(schedule["interval_minutes"])
                )
            except (TypeError, ValueError):
                due = True
        if not due:
            continue

        request = ReportRequest(
            **schedule["filters"], format=schedule["format"], title=schedule["name"]
        )
        payload, _content_type = generate_report(db, request)
        out_dir = (report_dir() / "generated").resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        raw_id = re.sub(r"[^A-Za-z0-9_-]", "-", str(schedule["id"]))[:48] or "schedule"
        filename = f"{raw_id}-{stamp}.{request.format}"
        target = (out_dir / filename).resolve()
        if target.parent != out_dir:
            raise ValueError("generated report path escapes output directory")
        target.write_bytes(payload)
        schedule["last_run_at"] = now.isoformat()
        generated.append({"schedule_id": schedule["id"], "path": str(target)})

    path = _schedule_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(schedules, indent=2), encoding="utf-8")
    return generated
