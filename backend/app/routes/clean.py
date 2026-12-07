"""File-sanitization endpoint returning a safe, newly generated download."""

from __future__ import annotations

import json

from fastapi import APIRouter, File, UploadFile
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from app.config import settings
from app.services.cleaning import cleanup_clean_file, sanitize_file
from app.services.upload_service import cleanup_upload, persist_validated_upload

router = APIRouter(tags=["file sanitization"])


@router.post("/clean", summary="Create a sanitized copy of a supported file")
async def clean_file(file: UploadFile = File(..., description="Supported image, PDF, or DOCX file")) -> FileResponse:
    upload = await persist_validated_upload(file, settings)
    try:
        cleaned = sanitize_file(upload, settings)
    finally:
        cleanup_upload(upload)
    return FileResponse(
        cleaned.path,
        media_type=cleaned.media_type,
        filename=cleaned.filename,
        headers={"X-VeilScan-Sanitization-Report": json.dumps(cleaned.report.model_dump(), separators=(",", ":"))},
        background=BackgroundTask(cleanup_clean_file, cleaned),
    )
