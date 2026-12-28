"""Scoring service called by the NWDAF. Stateless: the caller sends a UE's
recent events and its previous trust score."""

from __future__ import annotations

import os
import time
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

from .model import Bundle
from .schema import EVENTS, HORIZON_S, WINDOW_S

SCORED = Counter("uetrust_ml_scored_total", "Windows scored", ["verdict"])
LATENCY = Histogram("uetrust_ml_score_seconds", "Time to score one window")
state: dict = {}


@asynccontextmanager
async def lifespan(_):
    state["bundle"] = Bundle.load(os.environ.get("UETRUST_BUNDLE", "artifacts/bundle.joblib"))
    yield


app = FastAPI(title="UE trust scoring", lifespan=lifespan)


class Event(BaseModel):
    ts: float
    event: Literal[tuple(EVENTS)]
    cell: str = ""


class ScoreRequest(BaseModel):
    supi: str
    end: float
    events: list[Event] = Field(max_length=20000)
    prev_trust: float | None = Field(default=None, ge=0, le=100)


class ModelChoice(BaseModel):
    name: str


@app.post("/score")
def score(req: ScoreRequest):
    start = time.perf_counter()
    try:
        out = state["bundle"].score([e.model_dump() for e in req.events], req.end, req.prev_trust)
    except (KeyError, TypeError, ValueError) as e:
        raise HTTPException(422, f"bad telemetry: {e}") from e
    LATENCY.observe(time.perf_counter() - start)
    SCORED.labels(out["verdict"]).inc()
    return {"supi": req.supi, **out}


@app.get("/models")
def models():
    """The model registry: what is loaded, how it was trained, which one decides."""
    b = state["bundle"]
    return {"active": b.primary, "available": sorted(b.classifiers), "features": b.columns,
            "window_seconds": WINDOW_S, "history_seconds": HORIZON_S, **b.meta}


@app.put("/models/active")
def select_model(choice: ModelChoice):
    """Switch the deciding classifier until the next restart."""
    try:
        state["bundle"].select(choice.name)
    except KeyError as e:
        raise HTTPException(404, f"no model named {choice.name!r}") from e
    return {"active": choice.name}


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
