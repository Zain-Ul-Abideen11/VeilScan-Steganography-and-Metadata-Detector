"""LSB hide and detection endpoints."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fastapi import APIRouter, File, Form, UploadFile
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from app.config import settings
from app.schemas.analysis import ExternalLSBAnalysisResponse, SteganographyAnalysisResponse
from app.services.steganography import analyse_external_lsb, analyse_image, embed_message
from app.services.upload_service import cleanup_upload, persist_validated_upload

router = APIRouter(prefix="/steganography", tags=["steganography"])


@router.post("/hide", summary="Embed a text message in a PNG using VeilScan's documented RGB-LSB format")
async def hide_message(
    file: UploadFile = File(..., description="PNG carrier image"),
    message: str = Form(default="", description="Non-empty UTF-8 text to embed"),
) -> FileResponse:
    upload = await persist_validated_upload(file, settings, {"png"})
    output_path: Path | None = None
    try:
        stego = embed_message(upload.path, message)
        fd, raw_path = tempfile.mkstemp(prefix="veilscan_stego_", suffix=".png", dir=settings.temporary_directory_path())
        os.close(fd)
        output_path = Path(raw_path)
        stego.image.save(output_path, format="PNG")
        stego.image.close()
        return FileResponse(
            output_path,
            media_type="image/png",
            filename="veilscan-stego.png",
            headers={
                "X-VeilScan-Payload-Format": "VSCN-LSB1",
                "X-VeilScan-Capacity-Bytes": str(stego.capacity_bytes),
            },
            background=BackgroundTask(output_path.unlink, missing_ok=True),
        )
    except Exception:
        if output_path is not None:
            output_path.unlink(missing_ok=True)
        raise
    finally:
        cleanup_upload(upload)


@router.post("/detect", response_model=SteganographyAnalysisResponse, summary="Analyze image pixels and test VeilScan's known LSB format")
async def detect_steganography(file: UploadFile = File(..., description="Supported image file")) -> SteganographyAnalysisResponse:
    upload = await persist_validated_upload(file, settings, {"jpg", "png", "tiff", "webp"})
    try:
        return analyse_image(upload.path)
    finally:
        cleanup_upload(upload)


@router.post(
    "/external-lsb",
    response_model=ExternalLSBAnalysisResponse,
    summary="Conservatively test common external sequential LSB text conventions",
)
async def analyze_external_lsb(
    file: UploadFile = File(..., description="Supported image file"),
    passphrase: str | None = Form(default=None, description="Optional passphrase; used only by recognised supported encryption envelopes"),
) -> ExternalLSBAnalysisResponse:
    upload = await persist_validated_upload(file, settings, {"jpg", "png", "tiff", "webp"})
    try:
        return analyse_external_lsb(upload.path, passphrase)
    finally:
        cleanup_upload(upload)
