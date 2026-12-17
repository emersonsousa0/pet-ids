"""Regra de decisao: o que vira alerta. Sem I/O, para ser testada isoladamente."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .models import FlowRef, MLPrediction, SuricataAlert


@dataclass(frozen=True)
class AlertDraft:
    source: str  # 'suricata' ou 'ml' (CHECK da tabela alerts)
    flow: FlowRef
    signature: str | None = None
    description: str | None = None
    severity: str | None = None
    occurred_at: datetime | None = None
    score: float | None = None
    model_name: str | None = None
    model_version: str | None = None
    artifact_path: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


def from_rule(alert: SuricataAlert) -> AlertDraft:
    """Alerta de regra ja e uma deteccao: nao passa por limiar."""
    meta = {
        "sid": alert.signature_id,
        "category": alert.category,
        "action": alert.action,
        "service": alert.service,
    }
    return AlertDraft(
        source="suricata",
        flow=alert.flow(),
        signature=alert.signature,
        description=alert.category,
        severity=None if alert.severity is None else str(alert.severity),
        occurred_at=alert.timestamp,
        metadata={k: v for k, v in meta.items() if v is not None},
    )


def from_prediction(pred: MLPrediction, threshold: float) -> AlertDraft | None:
    """Alerta de ML so existe quando o score alcanca o limiar (score >= limiar)."""
    if pred.score < threshold:
        return None
    return AlertDraft(
        source="ml",
        flow=pred.flow(),
        description=f"Score {pred.score:.4f} >= limiar {threshold}",
        occurred_at=pred.started_at,
        score=pred.score,
        model_name=pred.model_name,
        model_version=pred.model_version,
        artifact_path=pred.artifact_path,
        metadata={"threshold": threshold, "prediction": pred.prediction},
    )
