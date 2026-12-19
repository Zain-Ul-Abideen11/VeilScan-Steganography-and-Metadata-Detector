# Phase 2 Analysis Design

## VeilScan LSB payload format

`POST /api/steganography/hide` accepts only validated PNG files. It encodes a UTF-8 text payload in the least-significant bit of the red, green, and blue components of successive pixels. Alpha is never used. The payload is:

1. The fixed ASCII marker `VSCN-LSB1`.
2. A four-byte big-endian UTF-8 payload length.
3. The UTF-8 message bytes.
4. The first 16 bytes of the SHA-256 hash of the message.

The implementation calculates capacity before changing pixels. The output is a new PNG; source uploads are never modified. RGB changes are at most one intensity level, normally visually imperceptible. This simple technique is educational and is not claimed to be undetectable or robust against recompression.

## Detection method and confidence

Detection first performs a controlled extraction test for the VeilScan payload format. It reports `SUPPORTED_PAYLOAD_DETECTED` only if the marker, declared length, UTF-8 decoding, and checksum all validate. A score of 100 in that state is a direct-verification indicator, not a statistical probability.

For every supported image, the engine also calculates RGB LSB-one rates, aggregate LSB imbalance, pairwise even/odd histogram chi-square ratio, and grayscale intensity entropy. If no supported payload is extracted, it may report `SUSPICIOUS_PATTERNS` with a deterministic evidence index:

- 20 points when aggregate RGB LSB imbalance is at most 0.01.
- 15 points when pairwise LSB chi-square ratio is at most 0.1.

The resulting 0–35 value is not a probability and never establishes hidden content. Otherwise, the result is `INCONCLUSIVE`; that does not prove that no hidden data exists. Compression, palettes, editing, and ordinary source content can cause unusual pixel statistics. The engine does not cover all steganography approaches, encrypted payloads, transformed-domain methods, or data damaged by recompression.

## External LSB analysis

External LSB Analysis is separate from the VeilScan known-format verifier. It tests a bounded set of common sequential conventions: RGB, BGR, and individual R/G/B channels; row-major and column-major pixel traversal; bit plane 0, bit plane 1, and a two-plane 1→0 path; MSB-first and LSB-first byte assembly; 32-bit big/little-endian length headers; and NUL, `#####`, `###`, and `<END>` terminators.

The result is `EXTERNAL_LSB_TEXT_CONFIRMED` only if one tested path yields a recognised frame, valid UTF-8, and sufficiently human-readable text with meaningful alphanumeric content. This avoids treating random printable fragments as messages. Compatible sequential Devglan-style images may be extracted through this generic pathway, but VeilScan does not claim that Devglan has one permanent public format or that all Devglan images are decodable. Passphrases are retained only for a future recognised authenticated encryption envelope; no arbitrary encrypted bytes are decrypted or labelled extracted.

## Deterministic privacy-risk score

The assessment service scores only metadata findings extracted by the existing deterministic metadata service. Scores are additive and capped at 100: GPS latitude or longitude is 40 each; author, last editor, or comments is 20 each; a capture time is 15; keywords are 10; and listed device, software, title, and subject fields are 5. Verdicts are `SAFE` at 0, `LOW` at 1–19, `MEDIUM` at 20–49, and `HIGH` at 50–100. No AI or guessed risk contribution is involved.

## Clean File scope

Image cleaning decodes pixels, clears RGB LSBs, and saves a new PNG without copied EXIF/Pillow metadata. This removes VeilScan's known RGB-LSB payload, but does not prove that all hiding techniques are removed.

PDF cleaning rewrites pages without the PDF document-information dictionary. DOCX cleaning rewrites the document and removes values from the standard core and extended property XML parts. These transformations preserve ordinary content as far as the underlying libraries can, but do not guarantee removal of custom properties, annotations, embedded objects, hidden text, tracked changes, complete revision history, or every possible metadata store. Users should review cleaned documents before relying on them for high-risk disclosure.
