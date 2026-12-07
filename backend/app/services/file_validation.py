"""Content-signature and container validation for allowed uploads."""

from __future__ import annotations

import zipfile
from dataclasses import dataclass
from pathlib import Path

from app.config import Settings
from app.utils.errors import ScanError


@dataclass(frozen=True, slots=True)
class FileFormat:
    extension: str
    kind: str
    media_types: tuple[str, ...]


FORMATS: dict[str, FileFormat] = {
    "jpg": FileFormat("jpg", "image", ("image/jpeg",)),
    "png": FileFormat("png", "image", ("image/png",)),
    "tiff": FileFormat("tiff", "image", ("image/tiff",)),
    "webp": FileFormat("webp", "image", ("image/webp",)),
    "pdf": FileFormat("pdf", "document", ("application/pdf",)),
    "docx": FileFormat(
        "docx",
        "document",
        ("application/vnd.openxmlformats-officedocument.wordprocessingml.document",),
    ),
}

_EXTENSION_ALIASES = {"jpeg": "jpg", "tif": "tiff"}


def normalized_extension(filename: str | None) -> str:
    suffix = Path(filename or "").suffix.lower().lstrip(".")
    return _EXTENSION_ALIASES.get(suffix, suffix)


def detect_format(header: bytes) -> FileFormat | None:
    if header.startswith(b"\xff\xd8\xff"):
        return FORMATS["jpg"]
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return FORMATS["png"]
    if header.startswith((b"II*\x00", b"MM\x00*")):
        return FORMATS["tiff"]
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return FORMATS["webp"]
    if header.startswith(b"%PDF-"):
        return FORMATS["pdf"]
    if header.startswith(b"PK\x03\x04"):
        return FORMATS["docx"]
    return None


def validate_upload_declaration(filename: str | None, content_type: str | None) -> str:
    extension = normalized_extension(filename)
    if extension not in FORMATS:
        raise ScanError("Unsupported file extension.", 415, "unsupported_extension")
    declared_type = (content_type or "").lower().split(";", 1)[0].strip()
    allowed = set(FORMATS[extension].media_types) | {"", "application/octet-stream"}
    if declared_type not in allowed:
        raise ScanError("The declared MIME type does not match the file extension.", 415, "mime_mismatch")
    return extension


def validate_file(path: Path, declared_extension: str, settings: Settings) -> FileFormat:
    with path.open("rb") as source:
        detected = detect_format(source.read(32))
    if not detected:
        raise ScanError("Unsupported or unrecognized file signature.", 415, "invalid_signature")
    if detected.extension != declared_extension:
        raise ScanError("The file signature does not match its extension.", 415, "signature_mismatch")
    if detected.extension == "docx":
        _validate_docx_container(path, settings)
    return detected


def _validate_docx_container(path: Path, settings: Settings) -> None:
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            required = {"[Content_Types].xml", "word/document.xml"}
            if not required.issubset(names):
                raise ScanError("The DOCX container is missing required document parts.", 422, "malformed_document")
            total_uncompressed = sum(info.file_size for info in archive.infolist())
            if total_uncompressed > settings.max_document_uncompressed_bytes:
                raise ScanError("The DOCX expands beyond the configured safe processing limit.", 413, "document_too_large")
            for info in archive.infolist():
                if info.filename.startswith(("/", "\\")) or ".." in Path(info.filename).parts:
                    raise ScanError("The DOCX contains an unsafe archive path.", 422, "malformed_document")
    except zipfile.BadZipFile as exc:
        raise ScanError("Malformed DOCX container.", 422, "malformed_document") from exc
