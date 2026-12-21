"""Schemas Pydantic para validacao de fluxos e resultados de inferencia (IDS 17)."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field, field_validator


class FlowRecord(BaseModel):
    """Registro de fluxo de rede conforme contrato de features."""

    flow_id: str = ""
    src_ip: str = Field(..., min_length=1)
    src_port: int = Field(..., ge=0, le=65535)
    dst_ip: str = Field(..., min_length=1)
    dst_port: int = Field(..., ge=0, le=65535)
    proto: str = Field(..., min_length=1)
    stime: float = Field(..., ge=0.0)
    ltime: float = Field(..., ge=0.0)
    dur: float = Field(..., ge=0.0)
    state: str = "unknown"
    service: str = "unknown"
    sbytes: int = Field(..., ge=0)
    dbytes: int = Field(..., ge=0)
    spkts: int = Field(..., ge=0)
    dpkts: int = Field(..., ge=0)
    sload: float = Field(..., ge=0.0)
    dload: float = Field(..., ge=0.0)
    smeansz: float = Field(..., ge=0.0)
    dmeansz: float = Field(..., ge=0.0)
    is_sm_ips_ports: int = Field(default=0, ge=0, le=1)

    @field_validator("proto", "state", "service", mode="before")
    @classmethod
    def _coerce_str(cls, value: Any) -> str:
        if value is None or str(value).strip() == "":
            return "unknown"
        return str(value).strip()

    def to_feature_dict(self) -> dict[str, Any]:
        """Retorna apenas as colunas de features numericas/categoricas para o modelo."""
        return {
            "proto": self.proto,
            "state": self.state,
            "service": self.service,
            "dur": self.dur,
            "sbytes": self.sbytes,
            "dbytes": self.dbytes,
            "spkts": self.spkts,
            "dpkts": self.dpkts,
            "sload": self.sload,
            "dload": self.dload,
            "smeansz": self.smeansz,
            "dmeansz": self.dmeansz,
            "is_sm_ips_ports": self.is_sm_ips_ports,
        }


class ClassificationResult(BaseModel):
    """Resultado da classificacao ML publicado para o servico de alertas."""

    flow_id: str = ""
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: str
    prediction: int
    score: float
    model_name: str
    model_version: str


def parse_stream_fields(fields: dict[str, Any]) -> dict[str, Any]:
    """Extrai o dicionario do fluxo tanto de `{'payload': json}` quanto de dict plano."""
    if "payload" in fields and isinstance(fields["payload"], str):
        parsed = json.loads(fields["payload"])
        if not isinstance(parsed, dict):
            raise ValueError("Campo 'payload' nao contem um objeto JSON")
        return parsed
    return dict(fields)
