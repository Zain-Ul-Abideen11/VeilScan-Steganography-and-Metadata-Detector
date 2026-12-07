"""Best-effort, transparent file sanitization without modifying source uploads."""

from __future__ import annotations

import os
import tempfile
import xml.etree.ElementTree as ElementTree
import zipfile
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from docx import Document
from PIL import Image, UnidentifiedImageError
from pypdf import PdfReader, PdfWriter

from app.config import Settings
from app.schemas.analysis import SanitizationReport
from app.services.upload_service import TemporaryUpload
from app.utils.errors import ScanError


@dataclass(frozen=True, slots=True)
class CleanFile:
    path: Path
    filename: str
    media_type: str
    report: SanitizationReport


def sanitize_file(upload: TemporaryUpload, settings: Settings) -> CleanFile:
    if upload.file_format.kind == "image":
        return _clean_image(upload.path, settings)
    if upload.file_format.extension == "pdf":
        return _clean_pdf(upload.path, settings)
    return _clean_docx(upload.path, settings)


def cleanup_clean_file(clean_file: CleanFile) -> None:
    clean_file.path.unlink(missing_ok=True)


def _output_path(settings: Settings, suffix: str) -> Path:
    fd, raw_path = tempfile.mkstemp(prefix=f"veilscan_clean_{uuid4().hex}_", suffix=suffix, dir=settings.temporary_directory_path())
    os.close(fd)
    return Path(raw_path)


def _clean_image(path: Path, settings: Settings) -> CleanFile:
    output = _output_path(settings, ".png")
    try:
        with Image.open(path) as source:
            source.load()
            image = source.convert("RGBA")
        pixels = bytearray(image.tobytes())
        # Clear RGB LSBs deliberately: merely re-encoding PNG would preserve a VeilScan LSB payload.
        for index in range(0, len(pixels), 4):
            pixels[index] &= 0xFE
            pixels[index + 1] &= 0xFE
            pixels[index + 2] &= 0xFE
        cleaned = Image.frombytes("RGBA", image.size, bytes(pixels))
        cleaned.save(output, format="PNG")
        cleaned.close()
        image.close()
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        output.unlink(missing_ok=True)
        raise ScanError("Malformed or unreadable image.", 422, "malformed_image") from exc
    return CleanFile(
        path=output,
        filename="veilscan-clean.png",
        media_type="image/png",
        report=SanitizationReport(
            input_type="image",
            output_type="png",
            operations_succeeded=[
                "Re-encoded decoded image pixels into a new PNG without copied EXIF or Pillow metadata.",
                "Cleared RGB least-significant bits, which removes VeilScan-supported LSB payloads.",
            ],
            operations_not_verified=[
                "This does not prove removal of every possible steganography technique, especially techniques outside RGB LSBs.",
                "Visual appearance is preserved apart from imperceptible RGB LSB changes; embedded color profiles and non-pixel metadata are not retained.",
            ],
        ),
    )


def _clean_pdf(path: Path, settings: Settings) -> CleanFile:
    output = _output_path(settings, ".pdf")
    try:
        reader = PdfReader(path, strict=False)
        if reader.is_encrypted:
            raise ScanError("Encrypted PDFs cannot be sanitized without a password.", 422, "encrypted_document")
        writer = PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        # pypdf otherwise writes its own /Producer entry. A null Info dictionary preserves no document-info properties.
        writer._info = None  # noqa: SLF001
        with output.open("wb") as target:
            writer.write(target)
    except ScanError:
        output.unlink(missing_ok=True)
        raise
    except Exception as exc:
        output.unlink(missing_ok=True)
        raise ScanError("Malformed or unreadable PDF document.", 422, "malformed_document") from exc
    return CleanFile(
        path=output,
        filename="veilscan-clean.pdf",
        media_type="application/pdf",
        report=SanitizationReport(
            input_type="pdf",
            output_type="pdf",
            operations_succeeded=["Rewrote PDF pages into a new file without the PDF document-information dictionary."],
            operations_not_verified=[
                "This does not prove removal of hidden objects, annotations, embedded files, XMP streams, or complete editing history.",
                "Visual rendering should be preserved, but complex PDF features may not survive a rewrite identically.",
            ],
        ),
    )


def _clean_docx(path: Path, settings: Settings) -> CleanFile:
    output = _output_path(settings, ".docx")
    rewritten: Path | None = None
    try:
        # Opening and saving through python-docx validates the document and retains normal body formatting/content.
        document = Document(path)
        document.save(output)
        rewritten = _output_path(settings, ".docx")
        _strip_docx_properties(output, rewritten)
        output.unlink(missing_ok=True)
        output = rewritten
        rewritten = None
    except Exception as exc:
        output.unlink(missing_ok=True)
        if rewritten is not None:
            rewritten.unlink(missing_ok=True)
        raise ScanError("Malformed or unreadable DOCX document.", 422, "malformed_document") from exc
    return CleanFile(
        path=output,
        filename="veilscan-clean.docx",
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        report=SanitizationReport(
            input_type="docx",
            output_type="docx",
            operations_succeeded=["Rewrote the DOCX and removed supported core and extended-property values from docProps XML."],
            operations_not_verified=[
                "Custom properties, tracked changes, comments in document content, hidden text, and prior revisions are not guaranteed removed.",
                "Complex Word features should be visually reviewed after sanitization.",
            ],
        ),
    )


def _strip_docx_properties(source: Path, destination: Path) -> None:
    with zipfile.ZipFile(source, "r") as input_archive, zipfile.ZipFile(destination, "w") as output_archive:
        for info in input_archive.infolist():
            content = input_archive.read(info.filename)
            if info.filename in {"docProps/core.xml", "docProps/app.xml"}:
                content = _empty_property_values(content)
            output_archive.writestr(info, content)


def _empty_property_values(content: bytes) -> bytes:
    root = ElementTree.fromstring(content)
    # Remove property elements rather than leaving empty date nodes: python-docx expects
    # present dcterms date elements to contain parseable W3CDTF values.
    for element in list(root):
        root.remove(element)
    return ElementTree.tostring(root, encoding="utf-8", xml_declaration=True)
