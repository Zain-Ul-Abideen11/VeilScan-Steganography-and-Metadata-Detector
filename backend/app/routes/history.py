"""Scan-history API. Stored summaries intentionally omit extracted metadata values."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, status

from app.schemas.analysis import HistoryItem, HistoryPage
from app.services.history_service import delete_all_scans, delete_scan, get_scan, list_scans

router = APIRouter(prefix="/history", tags=["scan history"])


@router.get("", response_model=HistoryPage, summary="List scan-history summaries")
def list_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
) -> HistoryPage:
    return list_scans(page, page_size)


@router.get("/{scan_id}", response_model=HistoryItem, summary="Get one scan-history summary")
def get_history_item(scan_id: str) -> HistoryItem:
    record = get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return record


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete one scan-history record")
def delete_history_item(scan_id: str) -> None:
    if not delete_scan(scan_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")


@router.delete("", summary="Delete all scan-history records")
def clear_history() -> dict[str, int]:
    return {"deleted": delete_all_scans()}
