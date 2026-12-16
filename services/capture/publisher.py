"""Leitor de eve.json e publicador no Redis Streams."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path
from typing import Any, Protocol

from services.capture.transformer import transform_alert_event, transform_flow_event

FLOWS_STREAM = os.getenv("REDIS_FLOWS_STREAM", "ids:flows")
ALERTS_STREAM = os.getenv("REDIS_ALERTS_STREAM", "ids:suricata_alerts")


class StreamClient(Protocol):
    """Interface minima de publicacao em streams."""

    def xadd(self, name: str, fields: dict[str, str]) -> Any: ...


class RedisStreamPublisher:
    """Publica eventos transformados nos streams configurados do Redis."""

    def __init__(
        self,
        client: StreamClient,
        flows_stream: str = FLOWS_STREAM,
        alerts_stream: str = ALERTS_STREAM,
    ) -> None:
        self.client = client
        self.flows_stream = flows_stream
        self.alerts_stream = alerts_stream

    def publish_event(self, event: dict[str, Any]) -> str | None:
        """Transforma e publica um evento `flow` ou `alert`. Retorna o stream usado."""
        flow_payload = transform_flow_event(event)
        if flow_payload is not None:
            self.client.xadd(self.flows_stream, {"payload": json.dumps(flow_payload)})
            return self.flows_stream

        alert_payload = transform_alert_event(event)
        if alert_payload is not None:
            self.client.xadd(self.alerts_stream, {"payload": json.dumps(alert_payload)})
            return self.alerts_stream

        return None


def process_eve_file(
    eve_path: Path,
    publisher: RedisStreamPublisher,
    follow: bool = False,
    poll_interval: float = 0.2,
) -> dict[str, int]:
    """Le um arquivo eve.json e publica fluxos e alertas no Redis Streams."""
    counts = {"flows": 0, "alerts": 0, "ignored": 0}

    while not eve_path.exists():
        if not follow:
            raise FileNotFoundError(f"Arquivo eve.json nao encontrado: {eve_path}")
        time.sleep(poll_interval)

    with eve_path.open("r", encoding="utf-8") as handle:
        while True:
            line = handle.readline()
            if not line:
                if not follow:
                    break
                time.sleep(poll_interval)
                continue

            stripped = line.strip()
            if not stripped:
                continue

            try:
                event = json.loads(stripped)
            except json.JSONDecodeError:
                counts["ignored"] += 1
                continue

            stream = publisher.publish_event(event)
            if stream == publisher.flows_stream:
                counts["flows"] += 1
            elif stream == publisher.alerts_stream:
                counts["alerts"] += 1
            else:
                counts["ignored"] += 1

    return counts


def main() -> None:
    import redis

    parser = argparse.ArgumentParser(description="Publica eve.json do Suricata no Redis Streams.")
    parser.add_argument("--eve-file", type=Path, required=True, help="Caminho para o eve.json")
    parser.add_argument(
        "--redis-url",
        default=os.getenv("REDIS_URL", "redis://redis:6379/0"),
        help="URL de conexao com o Redis",
    )
    parser.add_argument("--follow", action="store_true", help="Acompanha o arquivo em tempo real")
    args = parser.parse_args()

    client = redis.Redis.from_url(args.redis_url, decode_responses=True)
    publisher = RedisStreamPublisher(client)
    counts = process_eve_file(args.eve_file, publisher, follow=args.follow)
    print(json.dumps(counts))


if __name__ == "__main__":
    main()
