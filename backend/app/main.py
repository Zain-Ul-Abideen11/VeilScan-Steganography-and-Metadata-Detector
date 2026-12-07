"""FastAPI application entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import settings
from app.database import initialize_database
from app.routes import clean_router, health_router, history_router, scan_router, steganography_router
from app.utils.errors import ScanError


@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.3.0",
    description="Secure deterministic analysis with optional privacy-safe Groq explanations and scan history.",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
    expose_headers=["X-VeilScan-Capacity-Bytes", "X-VeilScan-Payload-Format", "X-VeilScan-Sanitization-Report"],
)


@app.exception_handler(ScanError)
async def scan_error_handler(_: Request, exc: ScanError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail, "code": exc.code})


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_: Request, __: RequestValidationError) -> JSONResponse:
    return JSONResponse(status_code=422, content={"detail": "Invalid request data.", "code": "validation_error"})


@app.exception_handler(Exception)
async def unhandled_error_handler(_: Request, __: Exception) -> JSONResponse:
    # Do not leak decoder, filesystem, or metadata content through API errors.
    return JSONResponse(status_code=500, content={"detail": "Internal server error.", "code": "internal_error"})


app.include_router(health_router, prefix="/api")
app.include_router(scan_router, prefix="/api")
app.include_router(steganography_router, prefix="/api")
app.include_router(clean_router, prefix="/api")
app.include_router(history_router, prefix="/api")
