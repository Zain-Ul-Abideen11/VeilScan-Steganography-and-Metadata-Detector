from __future__ import annotations

import io
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.config import Settings
from app.main import app


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> TestClient:
    test_settings = Settings(max_upload_bytes=1024 * 1024, temp_directory=str(tmp_path / "temporary"))
    from app.routes import steganography as steganography_route

    monkeypatch.setattr(steganography_route, "settings", test_settings)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def _embed_external(
    message: bytes,
    *,
    channels: tuple[int, ...] = (0, 1, 2),
    traversal: str = "row-major",
    plane: int = 0,
) -> bytes:
    """Build a common sequential external-LSB fixture (not a VeilScan envelope)."""
    image = Image.new("RGB", (96, 96), (82, 137, 201))
    pixels = bytearray(image.tobytes())
    bits = [(value >> shift) & 1 for value in message for shift in range(7, -1, -1)]
    coordinates = ((x, y) for y in range(96) for x in range(96)) if traversal == "row-major" else ((x, y) for x in range(96) for y in range(96))
    bit_index = 0
    for x, y in coordinates:
        for channel in channels:
            if bit_index >= len(bits):
                break
            offset = (y * 96 + x) * 3 + channel
            pixels[offset] = (pixels[offset] & ~(1 << plane)) | (bits[bit_index] << plane)
            bit_index += 1
        if bit_index >= len(bits):
            break
    assert bit_index == len(bits)
    output = io.BytesIO()
    Image.frombytes("RGB", image.size, bytes(pixels)).save(output, format="PNG")
    return output.getvalue()


def _post(client: TestClient, content: bytes, passphrase: str | None = None):
    data = {"passphrase": passphrase} if passphrase is not None else {}
    return client.post("/api/steganography/external-lsb", data=data, files={"file": ("external.png", content, "image/png")})


def test_external_rgb_delimiter_extraction(client: TestClient) -> None:
    # Common browser/tutorial convention also used by many external LSB demos:
    # RGB, row-major, one LSB per channel, then a text sentinel.
    response = _post(client, _embed_external(b"Devglan compatible external LSB message#####"))
    assert response.status_code == 200
    body = response.json()
    assert body["detection_status"] == "EXTERNAL_LSB_TEXT_CONFIRMED"
    assert body["extracted_message"] == "Devglan compatible external LSB message"
    assert "RGB" in body["extraction_method"]
    assert "five-hash terminator" in body["extraction_method"]


def test_external_channel_and_traversal_with_length_header(client: TestClient) -> None:
    message = b"Column traversal external text"
    payload = len(message).to_bytes(4, "big") + message
    response = _post(client, _embed_external(payload, channels=(2,), traversal="column-major", plane=1))
    assert response.status_code == 200
    body = response.json()
    assert body["detection_status"] == "EXTERNAL_LSB_TEXT_CONFIRMED"
    assert body["extracted_message"] == message.decode()
    assert "column-major" in body["extraction_method"]
    assert "B" in body["extraction_method"]
    assert "LSB1" in body["extraction_method"]
    assert "32-bit big-endian length header" in body["extraction_method"]


def test_external_lsb_passphrase_is_not_false_claimed(client: TestClient) -> None:
    response = _post(client, _embed_external(b"A framed message for evidence#####"), passphrase="not-logged-or-used")
    assert response.status_code == 200
    assert response.json()["detection_status"] == "EXTERNAL_LSB_TEXT_CONFIRMED"
    assert "no supported authenticated external encryption envelope" in response.json()["passphrase_note"]
    assert "not-logged-or-used" not in response.text


def test_external_control_is_not_confirmed(client: TestClient) -> None:
    output = io.BytesIO()
    Image.new("RGB", (96, 96), (83, 136, 202)).save(output, format="PNG")
    response = _post(client, output.getvalue())
    assert response.status_code == 200
    assert response.json()["detection_status"] != "EXTERNAL_LSB_TEXT_CONFIRMED"
    assert response.json()["extracted_message"] is None


def test_external_invalid_input(client: TestClient) -> None:
    response = client.post("/api/steganography/external-lsb", files={"file": ("invalid.png", b"not an image", "image/png")})
    assert response.status_code == 415
    assert response.json()["code"] == "invalid_signature"
