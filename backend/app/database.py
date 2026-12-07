"""SQLite persistence setup. Uploaded files and raw metadata are never persisted."""

from __future__ import annotations

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import settings


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)


class Base(DeclarativeBase):
    pass


def initialize_database() -> None:
    # Import registers models before SQLAlchemy creates their tables.
    from app.models.scan_record import ScanRecord  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _apply_scan_record_additive_migration()


def _apply_scan_record_additive_migration() -> None:
    """Keep Phase 1 databases usable without introducing a migration dependency."""
    if not settings.database_url.startswith("sqlite"):
        return
    required_columns = {
        "original_filename": "VARCHAR(255)",
        "risk_score": "INTEGER",
        "verdict": "VARCHAR(10)",
        "findings_summary": "TEXT",
    }
    existing = {column["name"] for column in inspect(engine).get_columns("scan_records")}
    with engine.begin() as connection:
        for name, sql_type in required_columns.items():
            if name not in existing:
                connection.execute(text(f"ALTER TABLE scan_records ADD COLUMN {name} {sql_type}"))
