"""Forensic metadata extraction. This module does not infer a risk score."""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ElementTree
import zipfile

import exifread
from docx import Document
from PIL import ExifTags, Image, UnidentifiedImageError
from pypdf import PdfReader

from app.schemas.scan import Finding
from app.utils.errors import ScanError


_IMAGE_UNAVAILABLE = [
    "Camera/device manufacturer", "Device model", "GPS latitude", "GPS longitude",
    "Capture date and time", "Software used",
]
_DOCX_UNAVAILABLE = [
    "Author", "Last modified by", "Creation date", "Modification date", "Application/software", "Title", "Subject", "Comments",
]
_PDF_UNAVAILABLE = [
    "Author", "Creator", "Producer", "Creation date", "Modification date", "Title", "Subject",
]


def _finding(field_name: str, value: Any, category: str, sensitive: bool, description: str) -> Finding:
    return Finding(field_name=field_name, value=_serialise(value), category=category, privacy_sensitive=sensitive, description=description)


def _serialise(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value) if not isinstance(value, (str, int, float, bool, type(None))) else value


def _ratio_to_float(value: Any) -> float:
    if hasattr(value, "num") and hasattr(value, "den"):
        return float(value.num) / float(value.den)
    if isinstance(value, tuple) and len(value) == 2:
        return float(value[0]) / float(value[1])
    return float(value)


def _dms_to_decimal(values: Any, reference: str) -> float | None:
    try:
        dms = list(values.values if hasattr(values, "values") else values)
        if len(dms) != 3:
            return None
        decimal = _ratio_to_float(dms[0]) + _ratio_to_float(dms[1]) / 60 + _ratio_to_float(dms[2]) / 3600
        return -decimal if reference.upper() in {"S", "W"} else decimal
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _exifread_gps(path: Path) -> tuple[float | None, float | None]:
    try:
        with path.open("rb") as source:
            tags = exifread.process_file(source, details=False, strict=False)
        latitude = _dms_to_decimal(tags.get("GPS GPSLatitude"), str(tags.get("GPS GPSLatitudeRef", ""))) if tags.get("GPS GPSLatitude") else None
        longitude = _dms_to_decimal(tags.get("GPS GPSLongitude"), str(tags.get("GPS GPSLongitudeRef", ""))) if tags.get("GPS GPSLongitude") else None
        return latitude, longitude
    except Exception:
        # Pillow still performs the primary extraction; malformed EXIF must not crash a scan.
        return None, None


def extract_image_metadata(path: Path) -> tuple[list[Finding], list[str]]:
    try:
        with Image.open(path) as image:
            image.verify()
        with Image.open(path) as image:
            findings = [
                _finding("Image dimensions", f"{image.width} x {image.height} px", "image", False, "Pixel dimensions available from the image header."),
                _finding("Image format", image.format or "Unavailable", "image", False, "Image format reported by the decoder."),
            ]
            exif = image.getexif()
            mapped = {ExifTags.TAGS.get(tag_id, str(tag_id)): value for tag_id, value in exif.items()}
            available: set[str] = set()
            field_specs = [
                ("Make", "Camera/device manufacturer", "device", True, "Device manufacturer recorded in EXIF metadata."),
                ("Model", "Device model", "device", True, "Device model recorded in EXIF metadata."),
                ("Software", "Software used", "software", True, "Software that created or last processed the image."),
            ]
            for tag, label, category, sensitive, description in field_specs:
                if mapped.get(tag) not in (None, ""):
                    findings.append(_finding(label, mapped[tag], category, sensitive, description))
                    available.add(label)
            capture_time = mapped.get("DateTimeOriginal") or mapped.get("DateTime")
            if capture_time not in (None, ""):
                description = (
                    "Original capture timestamp recorded in EXIF metadata."
                    if mapped.get("DateTimeOriginal") not in (None, "")
                    else "Image date recorded in EXIF metadata; it may represent a file update rather than original capture."
                )
                findings.append(_finding("Capture date and time", capture_time, "capture", True, description))
                available.add("Capture date and time")
            latitude, longitude = _exifread_gps(path)
            if latitude is not None:
                findings.append(_finding("GPS latitude", round(latitude, 7), "location", True, "Latitude converted from EXIF GPS coordinates to decimal degrees."))
                available.add("GPS latitude")
            if longitude is not None:
                findings.append(_finding("GPS longitude", round(longitude, 7), "location", True, "Longitude converted from EXIF GPS coordinates to decimal degrees."))
                available.add("GPS longitude")
            # Surface non-duplicative, printable EXIF tags as available metadata.
            known = {"Make", "Model", "DateTime", "DateTimeOriginal", "Software", "GPSInfo"}
            for tag, value in mapped.items():
                if tag not in known and value not in (None, "") and not isinstance(value, bytes):
                    findings.append(_finding(f"EXIF: {tag}", value, "exif", False, "Additional EXIF metadata exposed by the image file."))
            unavailable = [field for field in _IMAGE_UNAVAILABLE if field not in available]
            return findings, unavailable
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ScanError("Malformed or unreadable image.", 422, "malformed_image") from exc


def extract_docx_metadata(path: Path) -> tuple[list[Finding], list[str]]:
    try:
        properties = Document(path).core_properties
    except Exception as exc:
        raise ScanError("Malformed or unreadable DOCX document.", 422, "malformed_document") from exc
    field_specs = [
        ("author", "Author", "document", True, "Document author recorded in core properties."),
        ("last_modified_by", "Last modified by", "document", True, "Most recent editor recorded in core properties; this is not complete revision history."),
        ("created", "Creation date", "document", True, "Document creation date recorded in core properties."),
        ("modified", "Modification date", "document", True, "Last modification date recorded in core properties; this is not complete revision history."),
        ("title", "Title", "document", False, "Document title recorded in core properties."),
        ("subject", "Subject", "document", False, "Document subject recorded in core properties."),
        ("comments", "Comments", "document", True, "Comments field recorded in core properties."),
        ("keywords", "Keywords", "document", True, "Keywords recorded in core properties."),
    ]
    findings: list[Finding] = []
    available: set[str] = set()
    for attr, label, category, sensitive, description in field_specs:
        value = getattr(properties, attr, None)
        if value not in (None, ""):
            findings.append(_finding(label, value, category, sensitive, description))
            available.add(label)
    application = _docx_application(path)
    if application:
        findings.append(_finding("Application/software", application, "software", True, "Application recorded in the DOCX extended properties."))
        available.add("Application/software")
    unavailable = [field for field in _DOCX_UNAVAILABLE if field not in available]
    return findings, unavailable


def _docx_application(path: Path) -> str | None:
    """Read the optional extended-property value without loading document content."""
    try:
        with zipfile.ZipFile(path) as archive:
            payload = archive.read("docProps/app.xml")
        root = ElementTree.fromstring(payload)
        application = root.find("{http://schemas.openxmlformats.org/officeDocument/2006/extended-properties}Application")
        return application.text.strip() if application is not None and application.text else None
    except (KeyError, OSError, zipfile.BadZipFile, ElementTree.ParseError):
        return None


def extract_pdf_metadata(path: Path) -> tuple[list[Finding], list[str]]:
    try:
        reader = PdfReader(path, strict=False)
        if reader.is_encrypted:
            raise ScanError("Encrypted PDFs cannot be scanned without a password.", 422, "encrypted_document")
        metadata = reader.metadata or {}
    except ScanError:
        raise
    except Exception as exc:
        raise ScanError("Malformed or unreadable PDF document.", 422, "malformed_document") from exc
    field_specs = [
        ("author", "Author", "document", True, "PDF author field."),
        ("creator", "Creator", "software", True, "Application that created the PDF."),
        ("producer", "Producer", "software", True, "PDF producer or processing library."),
        ("creation_date", "Creation date", "document", True, "PDF creation date; availability depends on the producer."),
        ("modification_date", "Modification date", "document", True, "PDF modification date; this is not a complete editing history."),
        ("title", "Title", "document", False, "PDF title field."),
        ("subject", "Subject", "document", False, "PDF subject field."),
        ("keywords", "Keywords", "document", True, "PDF keywords field."),
    ]
    findings: list[Finding] = []
    available: set[str] = set()
    for attr, label, category, sensitive, description in field_specs:
        value = getattr(metadata, attr, None)
        if value not in (None, ""):
            findings.append(_finding(label, value, category, sensitive, description))
            available.add(label)
    for raw_key, value in metadata.items():
        label = str(raw_key).lstrip("/")
        if label not in {"Author", "Creator", "Producer", "CreationDate", "ModDate", "Title", "Subject", "Keywords"} and value not in (None, ""):
            findings.append(_finding(f"PDF: {label}", value, "document", False, "Additional PDF document-information property."))
    unavailable = [field for field in _PDF_UNAVAILABLE if field not in available]
    return findings, unavailable
