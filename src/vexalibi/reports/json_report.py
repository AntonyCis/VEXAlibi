"""Serialización JSON del reporte de auditoría."""

from __future__ import annotations

import json

from vexalibi.models.audit import AuditReport


def to_json(report: AuditReport, *, indent: int = 2) -> str:
    payload = report.model_dump(mode="json")
    return json.dumps(payload, ensure_ascii=False, indent=indent) + "\n"
