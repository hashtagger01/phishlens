from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .model import (
    DEFAULT_METRICS_PATH,
    DEFAULT_MODEL_PATH,
    ROOT_DIR,
    score_url,
    train_and_evaluate,
)

app = FastAPI(
    title="PhishLens API",
    version="0.1.0",
    description="Static ML-assisted URL phishing risk classifier without live external fetching.",
)

cors_origins = [
    o.strip()
    for o in os.getenv("CORS_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000").split(",")
    if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next: Any) -> Response:
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    )
    return response


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


class BatchScanRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=50)


@lru_cache(maxsize=1)
def get_model() -> Any:
    if not DEFAULT_MODEL_PATH.exists():
        train_and_evaluate()
    return joblib.load(DEFAULT_MODEL_PATH)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/metrics")
def get_metrics() -> dict[str, Any]:
    if not DEFAULT_METRICS_PATH.exists():
        return train_and_evaluate()
    return json.loads(DEFAULT_METRICS_PATH.read_text(encoding="utf-8"))


@app.post("/api/scan")
def scan_single(payload: ScanRequest) -> dict[str, Any]:
    cleaned = payload.url.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
    return score_url(cleaned, pipeline=get_model())


@app.post("/api/scan-batch")
def scan_batch(payload: BatchScanRequest) -> dict[str, Any]:
    model = get_model()
    results = [score_url(u.strip(), pipeline=model) for u in payload.urls if u.strip()]
    if not results:
        raise HTTPException(status_code=400, detail="No valid non-empty URLs supplied.")
    counts = {"MALICIOUS": 0, "SUSPICIOUS": 0, "BENIGN": 0}
    for res in results:
        counts[res["verdict"]] += 1
    results.sort(key=lambda r: r["risk_score"], reverse=True)
    return {"total": len(results), "counts": counts, "results": results}


FRONTEND_DIR = ROOT_DIR / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
