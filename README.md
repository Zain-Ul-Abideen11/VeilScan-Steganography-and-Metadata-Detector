# VeilScan

VeilScan is an AI based privacy-focused file scanner with a FastAPI backend and React frontend. It validates supported uploads, extracts metadata, applies deterministic privacy-risk rules, demonstrates a documented PNG LSB method, performs cautious pixel analysis, creates sanitized copies, and can use Groq to explain completed deterministic results.

## Current capabilities

- `GET /api/health` health check.
- `GET /api/scan/supported-formats` supported formats and configured upload limit.
- `POST /api/scan/metadata` deterministic metadata extraction for JPG/JPEG, PNG, TIFF, WebP, PDF, and DOCX.
- `POST /api/scan/analyze` metadata extraction plus deterministic privacy-risk assessment.
- `POST /api/scan/full` coordinated metadata, deterministic risk, image steganography (when applicable), optional Groq explanation, and history recording.
- `POST /api/steganography/hide` creates a new PNG containing a UTF-8 text payload using VeilScan's documented RGB-LSB format.
- `POST /api/steganography/detect` checks for a checksum-verified VeilScan payload and reports cautious pixel-statistical indicators.
- `POST /api/steganography/external-lsb` conservatively tests selected sequential external LSB conventions: RGB/BGR/channel paths, row/column traversal, bit planes, byte order, and recognised text length/delimiter framing.
- `POST /api/clean` returns a newly generated sanitized image, PDF, or DOCX download. Its `X-VeilScan-Sanitization-Report` response header contains a compact operation report.
- `GET /api/history` lists paginated non-sensitive scan summaries; `GET /api/history/{scan_id}`, `DELETE /api/history/{scan_id}`, and `DELETE /api/history` retrieve or delete history.
- Content-signature, extension, MIME-declaration, DOCX-container, file-size, and decoder validation.
- Per-upload secure temporary storage with cleanup. Files and extracted metadata are not retained.

## Setup

Requirements: Python 3.11 or newer.

```bash
cd backend
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` for deployment. The application automatically loads a local `.env` file without overriding real environment variables. `VEILSCAN_DATABASE_URL` defaults to `sqlite:///./veilscan.db`; tables are initialized automatically at application startup. History stores an opaque scan ID, a display-only original filename basename, file type, status, timestamp, deterministic score/verdict, and a summary of field labels—not uploads or extracted metadata values.

To enable AI explanations, set `GROQ_API_KEY` and optionally `GROQ_MODEL` and `VEILSCAN_GROQ_TIMEOUT_SECONDS` in `.env`. Keys are used only by the backend and are never returned to clients. The default is Groq's currently supported `openai/gpt-oss-20b`; change `GROQ_MODEL` to a Llama model only when that model is available to your Groq account. AI is optional: without a key or when Groq is unavailable, full scans still return all deterministic results with `ai_explanation.status` set to `unavailable`.

## Run the backend

```bash
cd backend
source .venv/bin/activate
uvicorn app.main:app --reload
```

For an environment-configured launch (using `VEILSCAN_HOST`, `VEILSCAN_PORT`, and `VEILSCAN_DEBUG`), run `python run.py` instead.

Open Swagger UI at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs). The health check is at [http://127.0.0.1:8000/api/health](http://127.0.0.1:8000/api/health).

## Run the frontend

Requirements: Node.js 20 or newer.

```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173). The default `VITE_API_BASE_URL` in `frontend/.env.example` is `http://127.0.0.1:8000/api`; adjust it only when the backend is hosted elsewhere. This is the only frontend environment setting—the Groq key remains backend-only in `backend/.env`.

## Test

```bash
cd backend
source .venv/bin/activate
pytest -q
```

Validate the frontend production bundle:

```bash
cd frontend
npm run build
```

The test suite creates only synthetic files and covers signature checks, size limits, image EXIF/GPS fields, PDF/DOCX properties, absent metadata, malformed documents, LSB embedding and extraction, capacity checks, normal-image controls, deterministic risk scoring, image/PDF/DOCX cleaning, mocked Groq success/failure/rate-limit behavior, full scans, and history lifecycle operations.

## Complete API list

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Service health check. |
| GET | `/api/scan/supported-formats` | Allowed formats and configured upload limit. |
| POST | `/api/scan/metadata` | Deterministic metadata extraction. |
| POST | `/api/scan/analyze` | Metadata plus deterministic risk assessment. |
| POST | `/api/scan/full` | Complete backend scan with optional AI explanation and history record. |
| POST | `/api/steganography/hide` | Create a PNG containing a VeilScan LSB text payload. |
| POST | `/api/steganography/detect` | Detect VeilScan payloads and report cautious image statistics. |
| POST | `/api/steganography/external-lsb` | Conservatively analyze common external sequential LSB text patterns. |
| POST | `/api/clean` | Download a separately generated sanitized file. |
| GET | `/api/history` | Paginated scan-history summaries. |
| GET | `/api/history/{scan_id}` | One scan-history summary. |
| DELETE | `/api/history/{scan_id}` | Delete one history record. |
| DELETE | `/api/history` | Clear all history records. |

Swagger documents upload form fields and response structures at `/docs`.

## Frontend workflow

The React application includes a responsive Overview dashboard, File Scanner, results dashboard, Steganography Lab, history view, About page, and connection/settings page. File Scanner calls `/api/scan/full`; its results include backend findings, deterministic risk, applicable image steganography analysis, and AI status. Its **Clean file** button downloads a separately generated sanitized copy. The Steganography Lab calls the real hide/detect endpoints, and History calls the real pagination and deletion APIs. The browser never receives a Groq API key.

## AI explanation safety

The AI receives only a sanitized structured summary: metadata field names/categories, generic descriptions, deterministic risk output, and steganography status/indicators. It never receives uploaded bytes, filenames, metadata values, or extracted hidden-message text. The backend validates AI field names against the deterministic findings. AI cannot change scores, verdicts, or detection status. If unavailable, the full scan remains usable with a clear unavailable reason. See `docs/phase3-ai-and-history.md` for the precise boundary and history fields.

## Steganography: scope and limitations

Hide accepts only PNG because a lossless format is necessary to preserve the demo payload. It stores `VSCN-LSB1`, a length, UTF-8 message bytes, and a truncated SHA-256 checksum in RGB least-significant bits. The image is changed by no more than one RGB intensity level per modified channel, but the method is not claimed to be undetectable or resilient to compression.

Detection reports `SUPPORTED_PAYLOAD_DETECTED` only after a VeilScan marker, length, UTF-8 message, and checksum validate. Its score of 100 is direct verification, not probability. Without a verified payload, the 0–35 score is a documented deterministic evidence index: 20 points for very balanced aggregate RGB LSBs and 15 for a low pairwise LSB chi-square ratio. `SUSPICIOUS_PATTERNS` and `INCONCLUSIVE` are not proof of presence or absence of hidden data. See `docs/phase2-analysis.md` for the precise method and limits.

External LSB Analysis is a separate, conservative mode for common third-party sequential LSB payloads, including compatible Devglan-style RGB payloads. It tests selected channel orders, row/column traversal, bit planes, byte ordering, 32-bit text-length headers, and common terminators such as `#####`, `###`, NUL, and `<END>`. It exposes text only when a recognised frame produces valid UTF-8 meeting strict readability checks. It does not identify Devglan—or any other tool—universally, and cannot decrypt passphrase-protected data unless a supported authenticated envelope is recognised. A supplied passphrase is not logged or sent to AI.

## Deterministic privacy risk

The backend—not AI—adds documented points for exposed metadata and caps the result at 100. GPS coordinates add 40 points each; author/editor/comments 20; timestamps 15; keywords 10; and listed device, software, title, and subject fields 5. Verdicts are SAFE (0), LOW (1–19), MEDIUM (20–49), and HIGH (50–100). The response includes individual severities and tailored recommendations.

## Clean File scope

Image cleaning creates a fresh PNG without copied EXIF/Pillow metadata and clears all RGB LSBs, removing the VeilScan RGB-LSB format. PDF cleaning rewrites pages without its document-information dictionary. DOCX cleaning rewrites content and removes standard core and extended-property values. Clean File does not guarantee removal of every metadata store, steganography technique, custom property, annotation, tracked change, hidden text, or revision history; inspect the included sanitization report and review the output before sensitive sharing.

## Metadata limitations

Metadata exists only when a producer included it. Missing values are reported as unavailable and never invented. PDF and DOCX date/editor fields are limited properties, not a complete revision history. Metadata scanning does not establish whether a file is safe, malicious, or contains hidden data.
