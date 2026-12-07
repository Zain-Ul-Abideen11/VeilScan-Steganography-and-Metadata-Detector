# Phase 3 AI and History Design

## AI boundary

`POST /api/scan/full` always starts with deterministic file validation, metadata extraction, privacy-risk scoring, and (for images) steganography analysis. Groq is asked only to explain that completed result. It cannot change scores, verdicts, detection statuses, or extraction output.

The backend sends Groq a minimized JSON context containing field names, categories, privacy-sensitive flags, generic technical descriptions, deterministic score/verdict, risk explanations, recommendations, and steganography status/indicators. It does not send uploaded files, original filenames, metadata values, or extracted hidden-message text. AI field explanations are accepted only for field names the backend already produced.

`GROQ_API_KEY` and `GROQ_MODEL` remain backend environment variables. The request is asynchronous and has a configurable timeout. Missing credentials, timeouts, network errors, rate limiting, HTTP failures, and unusable model responses return `ai_explanation.status: "unavailable"`; the complete deterministic scan result is still returned.

## History storage

Full scans are recorded in SQLite with an opaque scan ID, display-only basename of the original filename, file type, timestamp, deterministic risk score/verdict, and a findings summary. The summary contains field labels, categories, sensitive-field count, and steganography status. It intentionally does not retain uploads, extracted metadata values, AI prompts, or hidden-message text.

History is paginated through `GET /api/history?page=1&page_size=20`; page size is limited to 100. Individual records and all records may be deleted through the documented DELETE endpoints.
