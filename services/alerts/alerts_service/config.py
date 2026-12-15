"""Configuracao lida de variaveis de ambiente."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    redis_url: str = "redis://localhost:6379/0"
    database_url: str = "postgresql://ids:ids_dev@localhost:5432/ids"
    rule_stream: str = "suricata.alerts"  # publicado pelo IDS 18
    ml_stream: str = "flows.predictions"  # publicado pelo IDS 17
    dead_stream: str = "alerts.dead"
    group: str = "alerts"
    consumer: str = "alerts-1"
    threshold: float = 0.5
    block_ms: int = 2000
    batch_size: int = 100

    def __post_init__(self) -> None:
        if not 0.0 <= self.threshold <= 1.0:
            raise ValueError(
                f"ALERT_THRESHOLD deve estar entre 0 e 1, recebido {self.threshold}"
            )

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        e = os.environ if env is None else env
        d = cls()
        return cls(
            redis_url=e.get("REDIS_URL", d.redis_url),
            database_url=e.get("DATABASE_URL", d.database_url),
            rule_stream=e.get("RULE_STREAM", d.rule_stream),
            ml_stream=e.get("ML_STREAM", d.ml_stream),
            dead_stream=e.get("DEAD_STREAM", d.dead_stream),
            group=e.get("ALERTS_GROUP", d.group),
            consumer=e.get("ALERTS_CONSUMER", d.consumer),
            threshold=float(e.get("ALERT_THRESHOLD", d.threshold)),
            block_ms=int(e.get("BLOCK_MS", d.block_ms)),
            batch_size=int(e.get("BATCH_SIZE", d.batch_size)),
        )
