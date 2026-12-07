"""Public API response contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class Finding(BaseModel):
    field_name: str = Field(..., examples=["GPS latitude"])
    value: Any = Field(..., examples=["37.7749"])
    category: str = Field(..., examples=["location"])
    privacy_sensitive: bool
    description: str


class MetadataScanResponse(BaseModel):
    scan_id: str
    scanned_at: datetime
    file_type: str
    findings: list[Finding]
    unavailable_fields: list[str]
    limitations: list[str]


class FormatDetails(BaseModel):
    extension: str
    media_types: list[str]
    kind: str


class SupportedFormatsResponse(BaseModel):
    max_upload_bytes: int
    formats: list[FormatDetails]


class ErrorResponse(BaseModel):
    detail: str
    code: str
