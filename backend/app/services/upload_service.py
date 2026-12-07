"""Safe, short-lived upload persistence shared by processing endpoints."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from fastapi import UploadFile

from app.config import Settings
from app.services.file_validation import FileFormat, validate_file, validate_upload_declaration
from app.utils.errors import ScanError


@dataclass(frozen=True, slots=True)
class TemporaryUpload:
    path: Path
    file_format: FileFormat


async def persist_validated_upload(
    upload: UploadFile, settings: Settings, allowed_extensions: set[str] | None = None
) -> TemporaryUpload:
    """Copy an upload to a random temporary filename and validate its content before use."""
    extension = validate_upload_declaration(upload.filename, upload.content_type)
    if allowed_extensions is not None and extension not in allowed_extensions:
        raise ScanError("This operation does not support the uploaded file type.", 415, "unsupported_operation_format")

    temporary_path: Path | None = None
    try:
        fd, raw_path = tempfile.mkstemp(
            prefix=f"veilscan_{uuid4().hex}_", suffix=f".{extension}", dir=settings.temporary_directory_path()
        )
        temporary_path = Path(raw_path)
        bytes_written = 0
        with os.fdopen(fd, "wb") as target:
            while chunk := await upload.read(1024 * 1024):
                bytes_written += len(chunk)
                if bytes_written > settings.max_upload_bytes:
                    raise ScanError("File exceeds the configured upload size limit.", 413, "file_too_large")
                target.write(chunk)
        if bytes_written == 0:
            raise ScanError("Uploaded file is empty.", 422, "empty_file")
        return TemporaryUpload(path=temporary_path, file_format=validate_file(temporary_path, extension, settings))
    except Exception:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise
    finally:
        await upload.close()


def cleanup_upload(upload: TemporaryUpload | None) -> None:
    if upload is not None:
        upload.path.unlink(missing_ok=True)
