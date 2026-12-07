"""Persistent scan history that excludes uploads and extracted metadata values."""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import func, select

from app.database import SessionLocal
from app.models.scan_record import ScanRecord
from app.schemas.analysis import HistoryItem, HistoryPage
from app.schemas.scan import Finding


def safe_original_filename(filename: str | None, fallback_extension: str) -> str:
    """Retain only a display basename; it is never used as a filesystem path."""
    candidate = Path((filename or "").replace("\\", "/")).name
    candidate = "".join(character for character in candidate if character.isprintable()).strip()
    return candidate[:255] or f"upload.{fallback_extension}"


def build_findings_summary(findings: list[Finding], steganography_status: str | None = None) -> str:
    summary: dict[str, object] = {
        "finding_fields": [finding.field_name for finding in findings],
        "categories": sorted({finding.category for finding in findings}),
        "privacy_sensitive_finding_count": sum(finding.privacy_sensitive for finding in findings),
    }
    if steganography_status is not None:
        summary["steganography_status"] = steganography_status
    return json.dumps(summary, separators=(",", ":"))


def record_scan(
    *,
    scan_id: str,
    original_filename: str,
    file_type: str,
    findings: list[Finding],
    risk_score: int | None = None,
    verdict: str | None = None,
    steganography_status: str | None = None,
) -> None:
    with SessionLocal() as session:
        session.add(ScanRecord(
            scan_id=scan_id,
            original_filename=original_filename,
            file_type=file_type,
            status="completed",
            risk_score=risk_score,
            verdict=verdict,
            findings_summary=build_findings_summary(findings, steganography_status),
        ))
        session.commit()


def list_scans(page: int, page_size: int) -> HistoryPage:
    with SessionLocal() as session:
        total = session.scalar(select(func.count()).select_from(ScanRecord)) or 0
        records = session.scalars(
            select(ScanRecord)
            .order_by(ScanRecord.created_at.desc(), ScanRecord.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
        return HistoryPage(items=[_to_schema(record) for record in records], page=page, page_size=page_size, total=total)


def get_scan(scan_id: str) -> HistoryItem | None:
    with SessionLocal() as session:
        record = session.scalar(select(ScanRecord).where(ScanRecord.scan_id == scan_id))
        return _to_schema(record) if record is not None else None


def delete_scan(scan_id: str) -> bool:
    with SessionLocal() as session:
        record = session.scalar(select(ScanRecord).where(ScanRecord.scan_id == scan_id))
        if record is None:
            return False
        session.delete(record)
        session.commit()
        return True


def delete_all_scans() -> int:
    with SessionLocal() as session:
        records = session.scalars(select(ScanRecord)).all()
        count = len(records)
        for record in records:
            session.delete(record)
        session.commit()
        return count


def _to_schema(record: ScanRecord) -> HistoryItem:
    summary = json.loads(record.findings_summary) if record.findings_summary else None
    return HistoryItem(
        scan_id=record.scan_id,
        original_filename=record.original_filename,
        file_type=record.file_type,
        scanned_at=record.created_at,
        risk_score=record.risk_score,
        verdict=record.verdict,
        findings_summary=summary,
    )
