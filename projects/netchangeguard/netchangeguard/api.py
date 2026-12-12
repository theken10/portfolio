"""FastAPI wrapper for offline configuration analysis."""
from __future__ import annotations
from typing import Any
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from .service import change_payload, trace_payload, validate_payload


class ValidationRequest(BaseModel):
    configs: dict[str, str] = Field(min_length=1)
    topology: dict[str, Any] | None = None


class ChangeRequest(BaseModel):
    before: dict[str, str] = Field(min_length=1)
    after: dict[str, str] = Field(min_length=1)


class TraceRequest(BaseModel):
    configs: dict[str, str] = Field(min_length=1)
    topology: dict[str, Any]
    packet: dict[str, Any]


app = FastAPI(title="NetChangeGuard API", version="1.0.0",
              description="Offline IOS XE-style configuration validation, change-risk analysis and IPv4 packet-path simulation.")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": "offline-analysis-only"}


@app.post("/api/v1/validate")
def validate(request: ValidationRequest) -> dict[str, Any]:
    try:
        return validate_payload(request.configs, request.topology)
    except (ValueError, KeyError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/change-risk")
def change_risk(request: ChangeRequest) -> dict[str, Any]:
    try:
        return change_payload(request.before, request.after)
    except (ValueError, KeyError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/trace")
def trace(request: TraceRequest) -> dict[str, Any]:
    try:
        return trace_payload(request.configs, request.topology, request.packet)
    except (ValueError, KeyError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
