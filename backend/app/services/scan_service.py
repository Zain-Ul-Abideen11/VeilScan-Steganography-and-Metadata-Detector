"""Coordinates safe temporary-file handling and deterministic extractors."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from fastapi import UploadFile

from app.config import Settings
from app.schemas.scan import MetadataScanResponse
from app.services.history_service import record_scan, safe_original_filename
from app.services.file_validation import FileFormat
from app.services.metadata_extractor import extract_docx_metadata, extract_image_metadata, extract_pdf_metadata
from app.services.upload_service import cleanup_upload, persist_validated_upload


async def save_and_scan(upload: UploadFile, settings: Settings) -> MetadataScanResponse:
    original_filename = upload.filename
    temporary_upload = None
    try:
        temporary_upload = await persist_validated_upload(upload, settings)
        findings, unavailable = extract_metadata(temporary_upload.path, temporary_upload.file_format)
        response = build_metadata_response(temporary_upload.file_format.extension, findings, unavailable)
        record_scan(
            scan_id=response.scan_id,
            original_filename=safe_original_filename(original_filename, temporary_upload.file_format.extension),
            file_type=temporary_upload.file_format.extension,
            findings=findings,
        )
        return response
    finally:
        cleanup_upload(temporary_upload)


def build_metadata_response(file_type: str, findings, unavailable) -> MetadataScanResponse:
    return MetadataScanResponse(
            scan_id=str(uuid4()),
            scanned_at=datetime.now(timezone.utc),
            file_type=file_type,
            findings=findings,
            unavailable_fields=unavailable,
            limitations=[
                "This endpoint reports metadata that is present and readable in the submitted file.",
                "Unavailable fields are not inferred, and document dates do not establish complete editing history.",
            ],
        )


def extract_metadata(path, file_format: FileFormat):
    if file_format.kind == "image":
        return extract_image_metadata(path)
    if file_format.extension == "pdf":
        return extract_pdf_metadata(path)
    return extract_docx_metadata(path)
