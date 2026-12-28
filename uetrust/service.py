"""Scoring service called by the NWDAF. Stateless: the caller sends a UE's
recent windows and its previous trust score."""

from __future__ import annotations

import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

from .features import HISTORY
from .model import Bundle

SCORED = Counter("uetrust_ml_scored_total", "Windows scored", ["verdict"])
LATENCY = Histogram("uetrust_ml_score_seconds", "Time to score one window")
state: dict = {}


@asynccontextmanager
async def lifespan(_):
    state["bundle"] = Bundle.load(os.environ.get("UETRUST_BUNDLE", "artifacts/bundle.joblib"))
    yield


app = FastAPI(title="UE trust scoring", lifespan=lifespan)


class ScoreRequest(BaseModel):
    supi: str
    windows: list[dict] = Field(min_length=1, max_length=HISTORY)
    prev_trust: float | None = Field(default=None, ge=0, le=100)


@app.post("/score")
def score(req: ScoreRequest):
    start = time.perf_counter()
    try:
        out = state["bundle"].score(req.windows, req.prev_trust)
    except (KeyError, TypeError, ValueError) as e:
        raise HTTPException(422, f"bad telemetry: {e}") from e
    LATENCY.observe(time.perf_counter() - start)
    SCORED.labels(out["verdict"]).inc()
    return {"supi": req.supi, **out}


@app.get("/model")
def model():
    b = state["bundle"]
    return {"primary": b.primary, "features": b.columns, "history_windows": HISTORY, **b.meta}


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
