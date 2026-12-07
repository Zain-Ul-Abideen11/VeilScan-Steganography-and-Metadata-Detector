from fastapi import APIRouter, File, UploadFile

from app.config import settings
from app.schemas.analysis import AnalyzeResponse, FullScanResponse
from app.schemas.scan import MetadataScanResponse, SupportedFormatsResponse
from app.services.file_validation import FORMATS
from app.services.full_scan_service import perform_full_scan
from app.services.risk_assessment import assess_privacy_risk
from app.services.scan_service import save_and_scan

router = APIRouter(prefix="/scan", tags=["metadata scanning"])


@router.post(
    "/metadata",
    response_model=MetadataScanResponse,
    summary="Extract privacy-relevant metadata from a supported file",
)
async def scan_metadata(file: UploadFile = File(..., description="JPG, PNG, TIFF, WebP, PDF, or DOCX file")) -> MetadataScanResponse:
    return await save_and_scan(file, settings)


@router.post("/analyze", response_model=AnalyzeResponse, summary="Extract metadata and apply deterministic privacy-risk rules")
async def analyze_file(file: UploadFile = File(..., description="JPG, PNG, TIFF, WebP, PDF, or DOCX file")) -> AnalyzeResponse:
    metadata = await save_and_scan(file, settings)
    return AnalyzeResponse(metadata=metadata, assessment=assess_privacy_risk(metadata.findings))


@router.post("/full", response_model=FullScanResponse, summary="Run deterministic analysis, optional image steganography analysis, and an AI explanation")
async def full_scan(file: UploadFile = File(..., description="JPG, PNG, TIFF, WebP, PDF, or DOCX file")) -> FullScanResponse:
    return await perform_full_scan(file, settings)


@router.get("/supported-formats", response_model=SupportedFormatsResponse, summary="List supported upload formats")
def supported_formats() -> SupportedFormatsResponse:
    return SupportedFormatsResponse(
        max_upload_bytes=settings.max_upload_bytes,
        formats=[
            {"extension": item.extension, "media_types": list(item.media_types), "kind": item.kind}
            for item in FORMATS.values()
        ],
    )
