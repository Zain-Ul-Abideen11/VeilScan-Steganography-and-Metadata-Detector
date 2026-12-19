"""VeilScan's transparent, supported LSB text format and cautious statistical analysis."""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, UnidentifiedImageError

from app.schemas.analysis import ExternalLSBAnalysisResponse, SteganographyAnalysisResponse
from app.utils.errors import ScanError


_MAGIC = b"VSCN-LSB1"
_DIGEST_BYTES = 16
_HEADER_BYTES = len(_MAGIC) + 4
_MAX_EXTERNAL_OUTPUT_BYTES = 32 * 1024
_EXTERNAL_CHANNEL_ORDERS: tuple[tuple[str, tuple[int, ...]], ...] = (
    ("RGB", (0, 1, 2)), ("BGR", (2, 1, 0)), ("R", (0,)), ("G", (1,)), ("B", (2,)),
)
_EXTERNAL_PLANES: tuple[tuple[str, tuple[int, ...]], ...] = (
    ("LSB0", (0,)), ("LSB1", (1,)), ("LSB1+LSB0", (1, 0)),
)
_DELIMITERS: tuple[tuple[str, bytes], ...] = (
    ("NUL terminator", b"\x00"), ("five-hash terminator", b"#####"),
    ("triple-hash terminator", b"###"), ("END terminator", b"<END>"),
)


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


def analyse_external_lsb(path: Path, passphrase: str | None = None) -> ExternalLSBAnalysisResponse:
    """Test common sequential RGB LSB conventions without treating chance text as evidence.

    A candidate is confirmed only with a recognised framing mechanism (length header or
    delimiter), valid UTF-8, and strict human-readable text checks. This intentionally
    excludes unframed printable fragments, which are common in random bitstreams.
    """
    try:
        with Image.open(path) as source:
            image = source.convert("RGB")
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ScanError("Malformed or unreadable image.", 422, "malformed_image") from exc

    stats, indicators, statistical_score = _statistical_analysis(image.convert("RGBA"))
    candidates: list[tuple[str, str]] = []
    patterns_tested = 0
    for traversal in ("row-major", "column-major"):
        for channel_name, channels in _EXTERNAL_CHANNEL_ORDERS:
            for plane_name, planes in _EXTERNAL_PLANES:
                bits = _external_bitstream(image, channels, planes, traversal)
                for byte_order in ("MSB-first", "LSB-first"):
                    patterns_tested += 1
                    payload = _pack_bits(bits, byte_order)
                    for method, message in _framed_text_candidates(payload):
                        label = f"{traversal}, {channel_name}, {plane_name}, {byte_order}; {method}"
                        if (label, message) not in candidates:
                            candidates.append((label, message))

    stats.update({
        "external_patterns_tested": patterns_tested,
        "external_candidate_count": len(candidates),
        "external_channel_orders": [name for name, _ in _EXTERNAL_CHANNEL_ORDERS],
        "external_bit_planes": [name for name, _ in _EXTERNAL_PLANES],
    })
    limits = [
        "External analysis tests selected sequential pixel orders, RGB channel orders, bit planes, byte orders, and common text framing only.",
        "A confirmed result requires recognised framing plus valid, sufficiently human-readable UTF-8 text. Random printable fragments are intentionally withheld.",
        "This does not provide universal steganography detection or extraction; keyed, encrypted, shuffled, transform-domain, compressed, and non-text payloads can remain inconclusive.",
        "Lossy JPEG and WebP processing can alter pixel LSBs, so their external-LSB results are weaker evidence than lossless images.",
    ]
    passphrase_note = (
        "A passphrase was supplied, but no supported authenticated external encryption envelope was identified; no decryption was attempted."
        if passphrase else
        "No passphrase was supplied. This version has no identified, authenticated external encryption envelope to decrypt."
    )
    if candidates:
        method, message = candidates[0]
        return ExternalLSBAnalysisResponse(
            detection_status="EXTERNAL_LSB_TEXT_CONFIRMED",
            confidence_score=90,
            confidence_basis="90 means a common sequential LSB traversal produced a framed, valid UTF-8, human-readable text payload. It is extraction evidence, not a probability or universal tool attribution.",
            suspicious_indicators=indicators + ["A framed external sequential LSB text payload passed UTF-8 and readability checks."],
            analysis_details=stats,
            extracted_message=message,
            extraction_method=method,
            passphrase_note=passphrase_note,
            limitations=limits,
        )
    if statistical_score:
        return ExternalLSBAnalysisResponse(
            detection_status="SUSPICIOUS_PATTERNS",
            confidence_score=statistical_score,
            confidence_basis="Deterministic statistical evidence index only; no framed external LSB text payload passed confirmation checks.",
            suspicious_indicators=indicators,
            analysis_details=stats,
            passphrase_note=passphrase_note,
            limitations=limits,
        )
    return ExternalLSBAnalysisResponse(
        detection_status="INCONCLUSIVE",
        confidence_score=0,
        confidence_basis="No framed external LSB text payload passed confirmation checks and selected statistical indicators were not triggered. This does not prove there is no hidden content.",
        suspicious_indicators=[],
        analysis_details=stats,
        passphrase_note=passphrase_note,
        limitations=limits,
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


def _external_bitstream(image: Image.Image, channels: tuple[int, ...], planes: tuple[int, ...], traversal: str) -> list[int]:
    """Return a bounded bitstream for one common external sequential convention."""
    pixels = image.tobytes()
    bits: list[int] = []
    coordinates = (
        ((x, y) for y in range(image.height) for x in range(image.width))
        if traversal == "row-major" else
        ((x, y) for x in range(image.width) for y in range(image.height))
    )
    for x, y in coordinates:
        offset = (y * image.width + x) * 3
        for channel in channels:
            value = pixels[offset + channel]
            for plane in planes:
                bits.append((value >> plane) & 1)
                if len(bits) >= _MAX_EXTERNAL_OUTPUT_BYTES * 8:
                    return bits
    return bits


def _pack_bits(bits: list[int], byte_order: str) -> bytes:
    usable = len(bits) - (len(bits) % 8)
    if byte_order == "MSB-first":
        return bytes(sum(bits[index + offset] << (7 - offset) for offset in range(8)) for index in range(0, usable, 8))
    return bytes(sum(bits[index + offset] << offset for offset in range(8)) for index in range(0, usable, 8))


def _framed_text_candidates(payload: bytes) -> list[tuple[str, str]]:
    candidates: list[tuple[str, str]] = []
    for label, length in (("32-bit big-endian length header", int.from_bytes(payload[:4], "big")), ("32-bit little-endian length header", int.from_bytes(payload[:4], "little"))):
        if 8 <= length <= min(4096, len(payload) - 4):
            text = _validated_text(payload[4:4 + length])
            if text is not None:
                candidates.append((label, text))
    for label, delimiter in _DELIMITERS:
        position = payload.find(delimiter)
        if 8 <= position <= 4096:
            text = _validated_text(payload[:position])
            if text is not None:
                candidates.append((label, text))
    unique: list[tuple[str, str]] = []
    for candidate in candidates:
        if candidate not in unique:
            unique.append(candidate)
    return unique


def _validated_text(payload: bytes) -> str | None:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not 8 <= len(text) <= 4096:
        return None
    readable = sum(character.isprintable() or character in "\n\r\t" for character in text)
    if readable / len(text) < 0.96:
        return None
    # A delimiter and random bytes can occasionally form short printable fragments.
    # Require meaningful textual content before exposing it to the user.
    if sum(character.isalnum() for character in text) < 4 or not any(character.isalpha() for character in text):
        return None
    return text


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
