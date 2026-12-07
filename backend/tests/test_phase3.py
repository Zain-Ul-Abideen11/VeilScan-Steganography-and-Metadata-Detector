from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path

import httpx
import pytest
from docx import Document
from fastapi.testclient import TestClient
from PIL import Image

from app.config import Settings
from app.main import app
from app.schemas.analysis import AIExplanation, RiskAssessment
from app.schemas.scan import Finding
from app.services import ai_explanation, full_scan_service


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> TestClient:
    test_settings = Settings(max_upload_bytes=1024 * 1024, temp_directory=str(tmp_path / "temporary"))
    from app.routes import scan as scan_route

    monkeypatch.setattr(scan_route, "settings", test_settings)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def _png_bytes() -> bytes:
    output = io.BytesIO()
    Image.new("RGB", (40, 40), color="navy").save(output, format="PNG")
    return output.getvalue()


def _docx_bytes() -> bytes:
    document = Document()
    document.add_paragraph("Document body")
    document.core_properties.author = "Test Author"
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


def _finding(value: str = "sensitive value") -> Finding:
    return Finding(field_name="Author", value=value, category="document", privacy_sensitive=True, description="Document author property.")


def _assessment() -> RiskAssessment:
    return RiskAssessment(score=20, verdict="MEDIUM", scoring_method="test", findings=[], recommendations=["Remove author metadata."])


class _Response:
    def __init__(self, status_code: int, payload: dict[str, object]) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict[str, object]:
        return self._payload


class _AsyncClient:
    def __init__(self, response: _Response | Exception) -> None:
        self.response = response
        self.request: dict[str, object] | None = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def post(self, *_args, **kwargs):
        self.request = kwargs
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def test_groq_success_uses_sanitized_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    content = json.dumps({
        "simple_explanation": "An author property was found.",
        "overall_risk_summary": "The deterministic result is medium risk.",
        "finding_explanations": [
            {"field_name": "Author", "explanation": "This can identify an editor."},
            {"field_name": "Invented field", "explanation": "Must not be returned."},
        ],
        "practical_recommendations": ["Use Clean File before sharing."],
    })
    fake = _AsyncClient(_Response(200, {"choices": [{"message": {"content": content}}]}))
    monkeypatch.setattr(ai_explanation.httpx, "AsyncClient", lambda **_kwargs: fake)

    result = asyncio.run(ai_explanation.generate_ai_explanation(
        [_finding("Ada Lovelace")], _assessment(), None, Settings(groq_api_key="test-key")
    ))
    assert result.status == "generated"
    assert [item.field_name for item in result.finding_explanations] == ["Author"]
    assert fake.request is not None
    sent_context = fake.request["json"]["messages"][1]["content"]  # type: ignore[index]
    assert "Ada Lovelace" not in sent_context
    assert "extracted_message" not in sent_context


def test_groq_missing_key_rate_limit_and_network_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    missing = asyncio.run(ai_explanation.generate_ai_explanation([_finding()], _assessment(), None, Settings(groq_api_key=None)))
    assert missing.status == "unavailable"
    assert "not configured" in (missing.unavailable_reason or "")

    rate_limited = _AsyncClient(_Response(429, {}))
    monkeypatch.setattr(ai_explanation.httpx, "AsyncClient", lambda **_kwargs: rate_limited)
    limited = asyncio.run(ai_explanation.generate_ai_explanation([_finding()], _assessment(), None, Settings(groq_api_key="test-key")))
    assert limited.status == "unavailable"
    assert "rate-limited" in (limited.unavailable_reason or "")

    server_error = _AsyncClient(_Response(503, {}))
    monkeypatch.setattr(ai_explanation.httpx, "AsyncClient", lambda **_kwargs: server_error)
    failed = asyncio.run(ai_explanation.generate_ai_explanation([_finding()], _assessment(), None, Settings(groq_api_key="test-key")))
    assert failed.status == "unavailable"
    assert "service is unavailable" in (failed.unavailable_reason or "")

    offline = _AsyncClient(httpx.ConnectError("offline"))
    monkeypatch.setattr(ai_explanation.httpx, "AsyncClient", lambda **_kwargs: offline)
    unavailable = asyncio.run(ai_explanation.generate_ai_explanation([_finding()], _assessment(), None, Settings(groq_api_key="test-key")))
    assert unavailable.status == "unavailable"
    assert "could not be reached" in (unavailable.unavailable_reason or "")


def test_full_image_scan_without_ai_and_history_lifecycle(client: TestClient) -> None:
    client.delete("/api/history")
    response = client.post("/api/scan/full", files={"file": ("private-image.png", _png_bytes(), "image/png")})
    assert response.status_code == 200
    body = response.json()
    assert body["steganography"] is not None
    assert body["ai_explanation"]["status"] == "unavailable"
    scan_id = body["metadata"]["scan_id"]

    listing = client.get("/api/history?page=1&page_size=1")
    assert listing.status_code == 200
    assert listing.json()["total"] == 1
    item = listing.json()["items"][0]
    assert item["scan_id"] == scan_id
    assert item["original_filename"] == "private-image.png"
    assert item["risk_score"] == body["assessment"]["score"]
    assert "finding_fields" in item["findings_summary"]
    assert "navy" not in json.dumps(item["findings_summary"])

    detail = client.get(f"/api/history/{scan_id}")
    assert detail.status_code == 200
    assert client.delete(f"/api/history/{scan_id}").status_code == 204
    assert client.get(f"/api/history/{scan_id}").status_code == 404
    assert client.delete("/api/history").json()["deleted"] == 0


def test_full_document_scan_marks_steganography_not_applicable(client: TestClient) -> None:
    client.delete("/api/history")
    response = client.post(
        "/api/scan/full",
        files={"file": ("private.docx", _docx_bytes(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["steganography"] is None
    assert "not applicable" in body["steganography_note"].lower()
    assert body["assessment"]["score"] >= 20


def test_full_scan_uses_mocked_ai_success(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_ai(*_args, **_kwargs) -> AIExplanation:
        return AIExplanation(
            status="generated",
            simple_explanation="A simple explanation.",
            overall_risk_summary="A deterministic summary.",
            practical_recommendations=["Review metadata."],
        )

    monkeypatch.setattr(full_scan_service, "generate_ai_explanation", fake_ai)
    response = client.post("/api/scan/full", files={"file": ("image.png", _png_bytes(), "image/png")})
    assert response.status_code == 200
    assert response.json()["ai_explanation"]["status"] == "generated"


def test_full_scan_invalid_input_preserves_validation(client: TestClient) -> None:
    response = client.post("/api/scan/full", files={"file": ("invalid.png", b"not an image", "image/png")})
    assert response.status_code == 415
    assert response.json()["code"] == "invalid_signature"
