"""Application errors which never include raw uploaded content in their messages."""

from __future__ import annotations


class ScanError(Exception):
    def __init__(self, detail: str, status_code: int = 400, code: str = "invalid_file") -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code
        self.code = code
