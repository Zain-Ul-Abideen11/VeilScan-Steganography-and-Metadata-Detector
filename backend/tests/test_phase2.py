from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from docx import Document
from fastapi.testclient import TestClient
from PIL import Image
from pypdf import PdfReader, PdfWriter

from app.config import Settings
from app.main import app
from app.schemas.scan import Finding
from app.services.risk_assessment import assess_privacy_risk


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> TestClient:
    test_settings = Settings(max_upload_bytes=1024 * 1024, temp_directory=str(tmp_path / "temporary"))
    from app.routes import clean as clean_route
    from app.routes import scan as scan_route
    from app.routes import steganography as steganography_route

    monkeypatch.setattr(clean_route, "settings", test_settings)
    monkeypatch.setattr(scan_route, "settings", test_settings)
    monkeypatch.setattr(steganography_route, "settings", test_settings)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def _png_bytes(size: tuple[int, int] = (80, 80)) -> bytes:
    output = io.BytesIO()
    Image.new("RGBA", size, color=(18, 42, 86, 200)).save(output, format="PNG")
    return output.getvalue()


def _pdf_bytes() -> bytes:
    output = io.BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    writer.add_metadata({"/Author": "VeilScan Test", "/Title": "Private PDF", "/Producer": "Fixture"})
    writer.write(output)
    return output.getvalue()


def _docx_bytes() -> bytes:
    document = Document()
    document.add_paragraph("A document whose content should remain intact.")
    document.core_properties.author = "VeilScan Test"
    document.core_properties.last_modified_by = "Test Editor"
    document.core_properties.title = "Private DOCX"
    document.core_properties.comments = "Internal metadata"
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


def _upload(client: TestClient, path: str, name: str, content: bytes, media_type: str, data: dict[str, str] | None = None):
    return client.post(path, data=data or {}, files={"file": (name, content, media_type)})


def test_lsb_hide_then_supported_extraction(client: TestClient) -> None:
    hidden = _upload(
        client, "/api/steganography/hide", "carrier.png", _png_bytes(), "image/png", {"message": "A private note ✓"}
    )
    assert hidden.status_code == 200
    assert hidden.headers["content-type"].startswith("image/png")
    assert hidden.headers["x-veilscan-payload-format"] == "VSCN-LSB1"

    detected = _upload(client, "/api/steganography/detect", "stego.png", hidden.content, "image/png")
    assert detected.status_code == 200
    body = detected.json()
    assert body["detection_status"] == "SUPPORTED_PAYLOAD_DETECTED"
    assert body["confidence_score"] == 100
    assert body["extracted_message"] == "A private note ✓"


def test_lsb_capacity_empty_message_and_png_restriction(client: TestClient) -> None:
    tiny = _upload(client, "/api/steganography/hide", "tiny.png", _png_bytes((5, 5)), "image/png", {"message": "too large"})
    assert tiny.status_code == 422
    assert tiny.json()["code"] == "insufficient_capacity"

    empty = _upload(client, "/api/steganography/hide", "carrier.png", _png_bytes(), "image/png", {"message": ""})
    assert empty.status_code == 422
    assert empty.json()["code"] == "empty_message"

    jpeg = io.BytesIO()
    Image.new("RGB", (20, 20)).save(jpeg, format="JPEG")
    wrong_type = _upload(client, "/api/steganography/hide", "carrier.jpg", jpeg.getvalue(), "image/jpeg", {"message": "text"})
    assert wrong_type.status_code == 415
    assert wrong_type.json()["code"] == "unsupported_operation_format"


def test_ordinary_image_is_inconclusive_not_positive(client: TestClient) -> None:
    response = _upload(client, "/api/steganography/detect", "ordinary.png", _png_bytes(), "image/png")
    assert response.status_code == 200
    body = response.json()
    assert body["detection_status"] == "INCONCLUSIVE"
    assert body["confidence_score"] == 0
    assert body["extracted_message"] is None
    assert "lsb_one_rates_rgb" in body["analysis_details"]


def test_deterministic_risk_scoring_and_severity() -> None:
    assessment = assess_privacy_risk([
        Finding(field_name="GPS latitude", value=1.0, category="location", privacy_sensitive=True, description=""),
        Finding(field_name="GPS longitude", value=2.0, category="location", privacy_sensitive=True, description=""),
        Finding(field_name="Author", value="A", category="document", privacy_sensitive=True, description=""),
        Finding(field_name="Device model", value="M", category="device", privacy_sensitive=True, description=""),
    ])
    assert assessment.score == 100
    assert assessment.verdict == "HIGH"
    assert [item.severity for item in assessment.findings] == ["HIGH", "HIGH", "MEDIUM", "LOW"]
    assert assess_privacy_risk([]).verdict == "SAFE"


def test_scan_analyze_integrates_metadata_and_rules(client: TestClient) -> None:
    document = Document()
    document.add_paragraph("metadata")
    document.core_properties.author = "Privacy Test"
    output = io.BytesIO()
    document.save(output)
    response = _upload(
        client,
        "/api/scan/analyze",
        "metadata.docx",
        output.getvalue(),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert response.status_code == 200
    assert response.json()["assessment"]["score"] >= 20
    assert response.json()["assessment"]["verdict"] in {"MEDIUM", "HIGH"}


def test_clean_image_removes_supported_payload_and_preserves_dimensions(client: TestClient) -> None:
    hidden = _upload(client, "/api/steganography/hide", "carrier.png", _png_bytes(), "image/png", {"message": "erase me"})
    cleaned = _upload(client, "/api/clean", "stego.png", hidden.content, "image/png")
    assert cleaned.status_code == 200
    report = json.loads(cleaned.headers["x-veilscan-sanitization-report"])
    assert report["output_type"] == "png"
    with Image.open(io.BytesIO(cleaned.content)) as image:
        assert image.size == (80, 80)
    detected = _upload(client, "/api/steganography/detect", "clean.png", cleaned.content, "image/png")
    assert detected.json()["detection_status"] != "SUPPORTED_PAYLOAD_DETECTED"


def test_clean_pdf_removes_document_information(client: TestClient) -> None:
    response = _upload(client, "/api/clean", "private.pdf", _pdf_bytes(), "application/pdf")
    assert response.status_code == 200
    metadata = PdfReader(io.BytesIO(response.content)).metadata
    assert metadata is None or metadata.author is None
    report = json.loads(response.headers["x-veilscan-sanitization-report"])
    assert "document-information" in report["operations_succeeded"][0]


def test_clean_docx_removes_core_properties_and_preserves_content(client: TestClient) -> None:
    response = _upload(
        client, "/api/clean", "private.docx", _docx_bytes(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )
    assert response.status_code == 200
    cleaned = Document(io.BytesIO(response.content))
    assert cleaned.paragraphs[0].text == "A document whose content should remain intact."
    assert cleaned.core_properties.author in (None, "")
    scan = _upload(
        client, "/api/scan/metadata", "clean.docx", response.content,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert "Author" in scan.json()["unavailable_fields"]


def test_clean_rejects_invalid_file(client: TestClient) -> None:
    response = _upload(client, "/api/clean", "fake.pdf", b"not a pdf", "application/pdf")
    assert response.status_code == 415
    assert response.json()["code"] == "invalid_signature"
