# VeilScan TODO

## Completed — Phase 1

- [x] Create modular FastAPI and SQLite foundation.
- [x] Configure environment-driven CORS, upload limits, and temporary processing location.
- [x] Implement secure file signature, extension, MIME, size, and DOCX-container validation.
- [x] Implement image, PDF, and DOCX metadata extraction and unified response schema.
- [x] Add endpoint and extraction tests using synthetic fixtures.
- [x] Document installation, startup, testing, limitations, and current status.

## Completed — Phase 2

- [x] Implement capacity-checked PNG RGB-LSB message embedding with checksum-verified extraction.
- [x] Add documented deterministic LSB/pixel statistical analysis and cautious detection statuses.
- [x] Add modular deterministic metadata privacy-risk scoring and `/api/scan/analyze`.
- [x] Add image, PDF, and DOCX Clean File generation with operation reports.
- [x] Add synthetic Phase 2 test coverage and document behavior and limitations.

## Completed — Phase 3

- [x] Add asynchronous Groq explanation integration with sanitized prompts and safe unavailable-service fallback.
- [x] Add full scan coordination for images and documents.
- [x] Add SQLite history persistence, pagination, lookup, and deletion APIs.
- [x] Add mocked AI and full-backend tests, and document all endpoints and environment configuration.

## Completed — Phase 4

- [x] Create responsive React/Vite/TypeScript frontend with Tailwind, Framer Motion, Recharts, and reusable UI components.
- [x] Integrate scanner, results, cleaning, steganography, dashboard, and history with actual backend endpoints.
- [x] Add frontend environment configuration that exposes no backend secret.
- [x] Build frontend production bundle and verify all prior backend tests remain passing.

## Completed — External LSB Analysis Upgrade

- [x] Add bounded, conservative external sequential LSB analysis and separate API/UI mode.
- [x] Test RGB delimiter and alternate channel/traversal/length-header external fixtures, passphrase non-claim behavior, and clean-image controls.
