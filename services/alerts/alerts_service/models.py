"""Contrato das mensagens de entrada. Cada mensagem do stream tem um campo `payload` com JSON.

ids:suricata_alerts segue docs/contracts/redis_streams_v1.md (campos planos, como no eve.json).
ids:ml_predictions (IDS 17) tambem e plano; a identificacao do fluxo aceita os nomes do banco
(protocol, started_at) e os do ids:flows (proto, stime, ltime).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import (
    AliasChoices,
    BaseModel,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

__all__ = ["FlowRef", "MLPrediction", "SuricataAlert", "ValidationError"]


def _epoch_to_datetime(value: Any) -> Any:
    """Aceita epoch em segundos (numero ou texto numerico) alem de ISO-8601."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, tz=UTC)
    if isinstance(value, str):
        try:
            return datetime.fromtimestamp(float(value), tz=UTC)
        except ValueError:
            return value
    return value


class FlowRef(BaseModel):
    """Identifica o fluxo. `flow_id` (do Suricata) e a chave exata quando existe."""

    flow_id: str | None = None
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(
        default=None, validation_alias=AliasChoices("protocol", "proto")
    )
    started_at: datetime | None = Field(
        default=None, validation_alias=AliasChoices("started_at", "stime")
    )
    ended_at: datetime | None = Field(
        default=None, validation_alias=AliasChoices("ended_at", "ltime")
    )

    model_config = {"populate_by_name": True}

    @model_validator(mode="before")
    @classmethod
    def _blank_to_none(cls, data: Any) -> Any:
        # o capture publica "" quando um campo nao existe
        if isinstance(data, dict):
            return {k: (None if v == "" else v) for k, v in data.items()}
        return data

    @field_validator("flow_id", mode="before")
    @classmethod
    def _flow_id_as_text(cls, v: Any) -> Any:
        return str(v) if isinstance(v, int) and not isinstance(v, bool) else v

    @field_validator("started_at", "ended_at", mode="before")
    @classmethod
    def _epoch(cls, v: Any) -> Any:
        return _epoch_to_datetime(v)


class MLPrediction(FlowRef):
    """Mensagem de ids:ml_predictions (IDS 17): campos planos, a identificacao do fluxo vem junto.

    `flow_id` costuma vir vazio (o capture ainda nao publica o flow_id); ver P12 no contrato.
    """

    prediction: int | None = None
    score: float = Field(ge=0.0, le=1.0)  # probabilidade de ataque (confirmado)
    model_name: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    artifact_path: str | None = None

    def flow(self) -> FlowRef:
        return FlowRef.model_validate(
            self.model_dump(include=set(FlowRef.model_fields))
        )


class SuricataAlert(BaseModel):
    """Alerta do Suricata em ids:suricata_alerts (campos planos)."""

    flow_id: str | None = None
    timestamp: datetime | None = None
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    proto: str | None = None
    service: str | None = None
    signature_id: int | None = None
    signature: str = Field(min_length=1)
    category: str | None = None
    severity: int | None = None
    action: str | None = None

    @field_validator("flow_id", mode="before")
    @classmethod
    def _flow_id_as_text(cls, v: Any) -> Any:
        return str(v) if isinstance(v, int) and not isinstance(v, bool) else v

    def flow(self) -> FlowRef:
        return FlowRef(
            flow_id=self.flow_id,
            src_ip=self.src_ip,
            src_port=self.src_port,
            dst_ip=self.dst_ip,
            dst_port=self.dst_port,
            protocol=self.proto,
        )
