"""Contrato das mensagens de entrada. Cada mensagem do stream tem um campo `payload` com JSON."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field, ValidationError

__all__ = ["FlowRef", "MLPrediction", "RuleAlert", "ValidationError"]


class FlowRef(BaseModel):
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    started_at: datetime | None = None
    ended_at: datetime | None = None


class MLPrediction(BaseModel):
    """Saida do servico de inferencia (IDS 17), uma mensagem por fluxo classificado."""

    flow: FlowRef
    score: float
    model_name: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    artifact_path: str | None = None
    label: str | None = None


class RuleAlert(BaseModel):
    """Alerta do Suricata normalizado pelo IDS 18."""

    flow: FlowRef
    signature: str = Field(min_length=1)
    sid: int | None = None
    severity: str | None = None
    description: str | None = None
    occurred_at: datetime | None = None
