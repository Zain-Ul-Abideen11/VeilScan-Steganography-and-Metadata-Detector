"""Schemas for deterministic Phase 2 analysis and sanitization APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.scan import Finding, MetadataScanResponse


class RiskFinding(BaseModel):
    field_name: str
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    points: int
    explanation: str


class RiskAssessment(BaseModel):
    score: int = Field(ge=0, le=100)
    verdict: Literal["SAFE", "LOW", "MEDIUM", "HIGH"]
    scoring_method: str
    findings: list[RiskFinding]
    recommendations: list[str]


class AnalyzeResponse(BaseModel):
    metadata: MetadataScanResponse
    assessment: RiskAssessment


class SteganographyAnalysisResponse(BaseModel):
    detection_status: Literal["SUPPORTED_PAYLOAD_DETECTED", "SUSPICIOUS_PATTERNS", "INCONCLUSIVE"]
    confidence_score: int = Field(ge=0, le=100)
    confidence_basis: str
    suspicious_indicators: list[str]
    analysis_details: dict[str, float | int | str | list[float] | list[str]]
    extracted_message: str | None = None
    limitations: list[str]


class ExternalLSBAnalysisResponse(BaseModel):
    """Conservative result from external sequential LSB candidate analysis."""

    detection_status: Literal["EXTERNAL_LSB_TEXT_CONFIRMED", "SUSPICIOUS_PATTERNS", "INCONCLUSIVE"]
    confidence_score: int = Field(ge=0, le=100)
    confidence_basis: str
    suspicious_indicators: list[str]
    analysis_details: dict[str, float | int | str | list[float] | list[str]]
    extracted_message: str | None = None
    extraction_method: str | None = None
    passphrase_note: str
    limitations: list[str]


class SanitizationReport(BaseModel):
    input_type: str
    output_type: str
    operations_succeeded: list[str]
    operations_not_verified: list[str]


class AIFieldExplanation(BaseModel):
    field_name: str
    explanation: str


class AIExplanation(BaseModel):
    status: Literal["generated", "unavailable"]
    simple_explanation: str | None = None
    overall_risk_summary: str | None = None
    finding_explanations: list[AIFieldExplanation] = []
    practical_recommendations: list[str] = []
    unavailable_reason: str | None = None


class FullScanResponse(BaseModel):
    metadata: MetadataScanResponse
    assessment: RiskAssessment
    steganography: SteganographyAnalysisResponse | None = None
    steganography_note: str
    ai_explanation: AIExplanation


class HistoryItem(BaseModel):
    scan_id: str
    original_filename: str | None
    file_type: str
    scanned_at: datetime
    risk_score: int | None
    verdict: str | None
    findings_summary: dict[str, object] | None


class HistoryPage(BaseModel):
    items: list[HistoryItem]
    page: int
    page_size: int
    total: int
