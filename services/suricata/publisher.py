"""Publica alertas do Suricata no Redis Streams."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Protocol

ALERTS_STREAM = os.getenv(
    "REDIS_ALERTS_STREAM",
    "ids:suricata_alerts",
)
ALERTS_DEDUP_SET = os.getenv(
    "REDIS_ALERTS_DEDUP_SET",
    "ids:suricata_alerts:seen",
)


class RedisClient(Protocol):
    """Interface mínima do cliente Redis."""

    def xadd(self, name: str, fields: dict[str, str]) -> Any: ...


def transform_alert(event: dict[str, Any]) -> dict[str, Any] | None:
    """Converte um evento alert do EVE para o contrato de alertas."""
    if event.get("event_type") != "alert":
        return None

    alert = event.get("alert") or {}

    return {
        "source": "regra",
        "flow_id": str(event.get("flow_id") or ""),
        "timestamp": str(event.get("timestamp") or ""),
        "src_ip": str(event.get("src_ip") or ""),
        "src_port": int(event.get("src_port") or 0),
        "dst_ip": str(event.get("dest_ip") or event.get("dst_ip") or ""),
        "dst_port": int(event.get("dest_port") or event.get("dst_port") or 0),
        "proto": str(event.get("proto") or "unknown").upper(),
        "service": event.get("app_proto"),
        "signature_id": int(alert.get("signature_id") or 0),
        "signature": str(alert.get("signature") or ""),
        "category": str(alert.get("category") or ""),
        "severity": int(alert.get("severity") or 0),
        "action": str(alert.get("action") or "allowed"),
    }


def alert_dedup_key(payload: dict[str, Any]) -> str:
    """Gera chave deterministica para deduplicar alertas ao reprocessar PCAPs."""
    raw = "|".join(
        str(payload.get(k, ""))
        for k in ("flow_id", "timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "signature_id")
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class RedisStreamPublisher:
    """Publica alertas no Redis Streams."""

    def __init__(
        self,
        client: RedisClient,
        stream: str = ALERTS_STREAM,
        dedup_set: str = ALERTS_DEDUP_SET,
    ) -> None:
        self.client = client
        self.stream = stream
        self.dedup_set = dedup_set

    def publish_event(self, event: dict[str, Any]) -> bool:
        """Publica o evento se ele for um alerta e ainda nao tiver sido publicado."""
        payload = transform_alert(event)

        if payload is None:
            return False

        sadd = getattr(self.client, "sadd", None)
        if callable(sadd) and sadd(self.dedup_set, alert_dedup_key(payload)) == 0:
            return False

        self.client.xadd(
            self.stream,
            {"payload": json.dumps(payload, ensure_ascii=False)},
        )
        return True


def process_eve_file(
    eve_path: Path,
    publisher: RedisStreamPublisher,
) -> dict[str, int]:
    """Processa o EVE JSON e publica somente alertas."""
    counts = {"alerts": 0, "ignored": 0}

    if not eve_path.is_file():
        raise FileNotFoundError(f"Arquivo eve.json não encontrado: {eve_path}")

    with eve_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                counts["ignored"] += 1
                continue

            if publisher.publish_event(event):
                counts["alerts"] += 1
            else:
                counts["ignored"] += 1

    return counts


def main() -> None:
    import redis

    parser = argparse.ArgumentParser(
        description="Publica alertas do Suricata no Redis Streams."
    )
    parser.add_argument("--eve-file", type=Path, required=True)
    parser.add_argument(
        "--redis-url",
        default=os.getenv("REDIS_URL", "redis://redis:6379/0"),
    )
    args = parser.parse_args()

    client = redis.Redis.from_url(
        args.redis_url,
        decode_responses=True,
    )
    client.ping()

    publisher = RedisStreamPublisher(client)
    counts = process_eve_file(args.eve_file, publisher)

    print(json.dumps(counts, ensure_ascii=False))


if __name__ == "__main__":
    main()
