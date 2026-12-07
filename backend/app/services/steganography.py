"""VeilScan's transparent, supported LSB text format and cautious statistical analysis."""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, UnidentifiedImageError

from app.schemas.analysis import SteganographyAnalysisResponse
from app.utils.errors import ScanError


_MAGIC = b"VSCN-LSB1"
_DIGEST_BYTES = 16
_HEADER_BYTES = len(_MAGIC) + 4


@dataclass(frozen=True, slots=True)
class StegoImage:
    image: Image.Image
    capacity_bytes: int


def embed_message(path: Path, message: str) -> StegoImage:
    if not message:
        raise ScanError("A non-empty text message is required.", 422, "empty_message")
    message_bytes = message.encode("utf-8")
    try:
        with Image.open(path) as source:
            if source.format != "PNG":
                raise ScanError("LSB embedding is supported only for PNG input.", 415, "png_required")
            image = source.convert("RGBA")
    except ScanError:
        raise
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ScanError("Malformed or unreadable PNG image.", 422, "malformed_image") from exc

    payload = _MAGIC + struct.pack(">I", len(message_bytes)) + message_bytes + hashlib.sha256(message_bytes).digest()[:_DIGEST_BYTES]
    capacity_bits = image.width * image.height * 3
    capacity_bytes = capacity_bits // 8
    if len(payload) * 8 > capacity_bits:
        raise ScanError(
            f"Message requires {len(payload)} bytes of payload capacity; image supports {capacity_bytes} bytes.",
            422,
            "insufficient_capacity",
        )
    pixels = bytearray(image.tobytes())
    for bit_index, bit in enumerate(_bytes_to_bits(payload)):
        pixel_index = (bit_index // 3) * 4 + (bit_index % 3)
        pixels[pixel_index] = (pixels[pixel_index] & 0xFE) | bit
    return StegoImage(Image.frombytes("RGBA", image.size, bytes(pixels)), capacity_bytes)


def analyse_image(path: Path) -> SteganographyAnalysisResponse:
    try:
        with Image.open(path) as source:
            image = source.convert("RGBA")
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ScanError("Malformed or unreadable image.", 422, "malformed_image") from exc

    extracted = _extract_supported_payload(image)
    details, indicators, heuristic_score = _statistical_analysis(image)
    limitations = [
        "Statistical patterns can be caused by ordinary editing, compression, palettes, or image content and do not prove steganography.",
        "A supported payload is reported only when VeilScan's magic marker, declared length, UTF-8 decoding, and checksum all validate.",
        "This analysis does not detect every hiding method, encrypted payload, transformed-domain technique, or payload damaged by recompression.",
    ]
    if extracted is not None:
        return SteganographyAnalysisResponse(
            detection_status="SUPPORTED_PAYLOAD_DETECTED",
            confidence_score=100,
            confidence_basis="100 means a VeilScan-supported payload was directly extracted and checksum-verified; it is not a statistical probability.",
            suspicious_indicators=indicators + ["Verified VeilScan LSB marker, length, UTF-8 message, and checksum."],
            analysis_details=details,
            extracted_message=extracted,
            limitations=limitations,
        )
    if heuristic_score:
        return SteganographyAnalysisResponse(
            detection_status="SUSPICIOUS_PATTERNS",
            confidence_score=heuristic_score,
            confidence_basis="Deterministic evidence index (not a probability): 20 points for unusually balanced LSB values and 15 for a low pairwise LSB chi-square ratio; no verified payload was extracted.",
            suspicious_indicators=indicators,
            analysis_details=details,
            limitations=limitations,
        )
    return SteganographyAnalysisResponse(
        detection_status="INCONCLUSIVE",
        confidence_score=0,
        confidence_basis="No supported payload was verified and the selected LSB heuristic conditions were not met; 0 does not prove absence of hidden data.",
        suspicious_indicators=[],
        analysis_details=details,
        limitations=limitations,
    )


def _bytes_to_bits(payload: bytes):
    for value in payload:
        for shift in range(7, -1, -1):
            yield (value >> shift) & 1


def _extract_supported_payload(image: Image.Image) -> str | None:
    capacity_bits = image.width * image.height * 3
    if capacity_bits < _HEADER_BYTES * 8:
        return None
    header = _read_bytes(image, _HEADER_BYTES)
    if not header.startswith(_MAGIC):
        return None
    length = struct.unpack(">I", header[len(_MAGIC):])[0]
    total_bytes = _HEADER_BYTES + length + _DIGEST_BYTES
    if length == 0 or total_bytes * 8 > capacity_bits:
        return None
    payload = _read_bytes(image, total_bytes)
    message_bytes = payload[_HEADER_BYTES:_HEADER_BYTES + length]
    checksum = payload[-_DIGEST_BYTES:]
    if hashlib.sha256(message_bytes).digest()[:_DIGEST_BYTES] != checksum:
        return None
    try:
        return message_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _read_bytes(image: Image.Image, count: int) -> bytes:
    pixels = image.tobytes()
    bits = []
    for bit_index in range(count * 8):
        pixel_index = (bit_index // 3) * 4 + (bit_index % 3)
        bits.append(pixels[pixel_index] & 1)
    return bytes(sum(bits[index + offset] << (7 - offset) for offset in range(8)) for index in range(0, len(bits), 8))


def _statistical_analysis(image: Image.Image) -> tuple[dict[str, float | int | list[float]], list[str], int]:
    pixels = image.tobytes()
    channels = [pixels[index::4] for index in range(3)]
    values = [value for channel in channels for value in channel]
    total = len(values)
    lsb_rates = [round(sum(value & 1 for value in channel) / len(channel), 6) for channel in channels]
    lsb_ones = sum(value & 1 for value in values)
    lsb_imbalance = abs(lsb_ones / total - 0.5) * 2
    pair_chi_square = 0.0
    for channel in channels:
        histogram = [0] * 256
        for value in channel:
            histogram[value] += 1
        for even in range(0, 256, 2):
            pair_total = histogram[even] + histogram[even + 1]
            if pair_total:
                pair_chi_square += (histogram[even] - histogram[even + 1]) ** 2 / pair_total
    chi_ratio = pair_chi_square / total
    histogram = [0] * 256
    for red, green, blue in zip(*channels):
        intensity = (red + green + blue) // 3
        histogram[intensity] += 1
    entropy = -sum((count / len(channels[0])) * math.log2(count / len(channels[0])) for count in histogram if count)
    details: dict[str, float | int | list[float]] = {
        "pixel_count": image.width * image.height,
        "lsb_one_rates_rgb": lsb_rates,
        "lsb_imbalance": round(lsb_imbalance, 6),
        "pairwise_lsb_chi_square_ratio": round(chi_ratio, 6),
        "intensity_entropy_bits": round(entropy, 6),
    }
    indicators: list[str] = []
    score = 0
    if lsb_imbalance <= 0.01:
        indicators.append("RGB LSB values are unusually close to a 50/50 split; this can occur after LSB embedding but also in ordinary images.")
        score += 20
    if chi_ratio <= 0.1:
        indicators.append("Pairwise LSB histogram differences are unusually low; this is a weak statistical indicator only.")
        score += 15
    return details, indicators, score
