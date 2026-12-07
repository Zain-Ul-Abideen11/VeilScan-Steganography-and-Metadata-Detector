"""Coordinates deterministic full scanning, privacy-safe AI explanations, and history."""

from __future__ import annotations

from fastapi import UploadFile

from app.config import Settings
from app.schemas.analysis import FullScanResponse
from app.services.ai_explanation import generate_ai_explanation
from app.services.history_service import record_scan, safe_original_filename
from app.services.risk_assessment import assess_privacy_risk
from app.services.scan_service import build_metadata_response, extract_metadata
from app.services.steganography import analyse_image
from app.services.upload_service import cleanup_upload, persist_validated_upload


async def perform_full_scan(upload: UploadFile, settings: Settings) -> FullScanResponse:
    original_filename = upload.filename
    temporary_upload = None
    try:
        temporary_upload = await persist_validated_upload(upload, settings)
        findings, unavailable = extract_metadata(temporary_upload.path, temporary_upload.file_format)
        metadata = build_metadata_response(temporary_upload.file_format.extension, findings, unavailable)
        assessment = assess_privacy_risk(findings)
        if temporary_upload.file_format.kind == "image":
            steganography = analyse_image(temporary_upload.path)
            steganography_note = "Image pixel and supported VeilScan LSB analysis completed."
            steganography_status = steganography.detection_status
        else:
            steganography = None
            steganography_note = "Steganography analysis is not applicable to PDF and DOCX files in this version."
            steganography_status = "NOT_APPLICABLE"
        ai_explanation = await generate_ai_explanation(findings, assessment, steganography, settings)
        record_scan(
            scan_id=metadata.scan_id,
            original_filename=safe_original_filename(original_filename, temporary_upload.file_format.extension),
            file_type=temporary_upload.file_format.extension,
            findings=findings,
            risk_score=assessment.score,
            verdict=assessment.verdict,
            steganography_status=steganography_status,
        )
        return FullScanResponse(
            metadata=metadata,
            assessment=assessment,
            steganography=steganography,
            steganography_note=steganography_note,
            ai_explanation=ai_explanation,
        )
    finally:
        cleanup_upload(temporary_upload)
