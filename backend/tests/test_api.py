from __future__ import annotations

import io
from pathlib import Path

import pytest
from docx import Document
from fastapi.testclient import TestClient
from PIL import Image
from PIL.TiffImagePlugin import IFDRational
from pypdf import PdfWriter
from sqlalchemy import select

from app.config import Settings
from app.database import SessionLocal
from app.main import app
from app.models.scan_record import ScanRecord
from app.services import scan_service


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> TestClient:
    test_settings = Settings(max_upload_bytes=1024 * 1024, temp_directory=str(tmp_path / "temporary"))
    monkeypatch.setattr(scan_service, "settings", test_settings, raising=False)
    # Route imports a settings singleton directly; override it explicitly for deterministic size tests.
    from app.routes import scan as scan_route
    monkeypatch.setattr(scan_route, "settings", test_settings)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def _jpeg_bytes(exif: Image.Exif | None = None) -> bytes:
    output = io.BytesIO()
    save_options = {"exif": exif.tobytes()} if exif is not None else {}
    Image.new("RGB", (8, 6), color="navy").save(output, format="JPEG", **save_options)
    return output.getvalue()


def _pdf_bytes(metadata: dict[str, str] | None = None) -> bytes:
    output = io.BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    if metadata:
        writer.add_metadata(metadata)
    writer.write(output)
    return output.getvalue()


def _docx_bytes() -> bytes:
    document = Document()
    document.add_paragraph("Synthetic metadata test")
    properties = document.core_properties
    properties.author = "VeilScan Test Author"
    properties.last_modified_by = "VeilScan Test Editor"
    properties.title = "Metadata Fixture"
    properties.subject = "Testing"
    properties.comments = "Synthetic comment"
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


def _post(client: TestClient, name: str, content: bytes, media_type: str):
    return client.post("/api/scan/metadata", files={"file": (name, content, media_type)})


def test_health_and_supported_formats(client: TestClient) -> None:
    assert client.get("/api/health").json()["status"] == "ok"
    body = client.get("/api/scan/supported-formats").json()
    assert body["max_upload_bytes"] == 1024 * 1024
    assert {item["extension"] for item in body["formats"]} == {"jpg", "png", "tiff", "webp", "pdf", "docx"}


def test_valid_image_upload_and_missing_metadata(client: TestClient) -> None:
    response = _post(client, "plain.jpg", _jpeg_bytes(), "image/jpeg")
    assert response.status_code == 200
    body = response.json()
    assert body["file_type"] == "jpg"
    assert any(item["field_name"] == "Image dimensions" for item in body["findings"])
    assert "GPS latitude" in body["unavailable_fields"]
    with SessionLocal() as session:
        record = session.scalar(select(ScanRecord).where(ScanRecord.scan_id == body["scan_id"]))
    assert record is not None
    assert record.file_type == "jpg"


def test_image_exif_extraction(client: TestClient) -> None:
    exif = Image.Exif()
    exif[271] = "Test Camera Corp"
    exif[272] = "Model X"
    exif[306] = "2026:01:02 03:04:05"
    exif[305] = "VeilScan Fixture"
    response = _post(client, "exif.jpeg", _jpeg_bytes(exif), "image/jpeg")
    assert response.status_code == 200
    fields = {item["field_name"]: item["value"] for item in response.json()["findings"]}
    assert fields["Camera/device manufacturer"] == "Test Camera Corp"
    assert fields["Device model"] == "Model X"
    assert fields["Software used"] == "VeilScan Fixture"
    assert fields["Capture date and time"] == "2026:01:02 03:04:05"


def test_gps_metadata_extraction(client: TestClient) -> None:
    exif = Image.Exif()
    exif[34853] = {
        1: "N",
        2: (IFDRational(37, 1), IFDRational(46, 1), IFDRational(3000, 100)),
        3: "W",
        4: (IFDRational(122, 1), IFDRational(25, 1), IFDRational(1000, 100)),
    }
    response = _post(client, "gps.jpg", _jpeg_bytes(exif), "image/jpeg")
    assert response.status_code == 200
    fields = {item["field_name"]: item["value"] for item in response.json()["findings"]}
    assert fields["GPS latitude"] == pytest.approx(37.775)
    assert fields["GPS longitude"] == pytest.approx(-122.4194444)


def test_pdf_metadata_extraction(client: TestClient) -> None:
    response = _post(client, "file.pdf", _pdf_bytes({"/Author": "Ada", "/Title": "Private report", "/Producer": "Test PDF"}), "application/pdf")
    assert response.status_code == 200
    fields = {item["field_name"]: item["value"] for item in response.json()["findings"]}
    assert fields["Author"] == "Ada"
    assert fields["Title"] == "Private report"


def test_docx_metadata_extraction(client: TestClient) -> None:
    response = _post(client, "file.docx", _docx_bytes(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    assert response.status_code == 200
    fields = {item["field_name"]: item["value"] for item in response.json()["findings"]}
    assert fields["Author"] == "VeilScan Test Author"
    assert fields["Last modified by"] == "VeilScan Test Editor"
    assert "Application/software" in fields


@pytest.mark.parametrize(
    ("name", "content", "media_type", "status", "code"),
    [
        ("script.exe", b"MZ" + b"x" * 20, "application/octet-stream", 415, "unsupported_extension"),
        ("pretend.jpg", b"not-an-image", "image/jpeg", 415, "invalid_signature"),
        ("mismatch.png", _jpeg_bytes(), "image/png", 415, "signature_mismatch"),
        ("bad.docx", b"PK\x03\x04broken", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", 422, "malformed_document"),
    ],
)
def test_invalid_and_malformed_uploads(client: TestClient, name: str, content: bytes, media_type: str, status: int, code: str) -> None:
    response = _post(client, name, content, media_type)
    assert response.status_code == status
    assert response.json()["code"] == code


def test_oversized_file(client: TestClient) -> None:
    response = _post(client, "big.jpg", b"\xff\xd8\xff" + b"x" * (1024 * 1024), "image/jpeg")
    assert response.status_code == 413
    assert response.json()["code"] == "file_too_large"


def test_request_error_without_file(client: TestClient) -> None:
    response = client.post("/api/scan/metadata")
    assert response.status_code == 422
    assert response.json()["code"] == "validation_error"
