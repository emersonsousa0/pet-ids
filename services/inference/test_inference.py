"""Testes unitarios para o servico de inferencia (IDS 17)."""

from __future__ import annotations

import json
from typing import Any

from services.inference.predictor import (
    FLOWS_STREAM,
    INVALID_STREAM,
    PREDICTIONS_STREAM,
    InferenceWorker,
)


class FakeModel:
    """Modelo fake para testes unitarios."""

    def predict(self, data: Any) -> list[int]:
        return [1 for _ in data]


class FakeRedisStreamClient:
    """Cliente Redis em memoria para testar XREADGROUP/XADD/XACK."""

    def __init__(self, entries: list[tuple[str, dict[str, Any]]]) -> None:
        self.entries = entries
        self.published: list[tuple[str, dict[str, str]]] = []
        self.acked: list[tuple[str, str, tuple[str, ...]]] = []

    def xgroup_create(self, name: str, groupname: str, id: str = "0", mkstream: bool = False) -> bool:
        return True

    def xreadgroup(
        self,
        groupname: str,
        consumername: str,
        streams: dict[str, str],
        count: int | None = None,
        block: int | None = None,
    ) -> list[tuple[str, list[tuple[str, dict[str, Any]]]]]:
        if not self.entries:
            return []
        batch = self.entries[:]
        self.entries.clear()
        return [(FLOWS_STREAM, batch)]

    def xack(self, name: str, groupname: str, *ids: str) -> int:
        self.acked.append((name, groupname, ids))
        return len(ids)

    def xadd(self, name: str, fields: dict[str, str]) -> str:
        self.published.append((name, fields))
        return f"{len(self.published)}-0"


def test_inference_classifies_flat_dict_from_pr34() -> None:
    flat_flow = {
        "src_ip": "192.168.56.101",
        "src_port": "54321",
        "dst_ip": "192.168.56.102",
        "dst_port": "80",
        "proto": "TCP",
        "stime": "1797429600.0",
        "ltime": "1797429601.5",
        "dur": "1.5",
        "state": "closed",
        "service": "http",
        "sbytes": "1200",
        "dbytes": "3400",
        "spkts": "10",
        "dpkts": "12",
        "sload": "800.0",
        "dload": "2266.6",
        "smeansz": "120.0",
        "dmeansz": "283.3",
        "is_sm_ips_ports": "0",
    }
    client = FakeRedisStreamClient([("1-0", flat_flow)])
    worker = InferenceWorker(client=client, model=FakeModel(), model_name="ids-rf", model_version="2")

    stats = worker.run_once()
    assert stats == {"classified": 1, "rejected": 0}
    assert len(client.published) == 1
    assert client.published[0][0] == PREDICTIONS_STREAM
    payload = json.loads(client.published[0][1]["payload"])
    assert payload["prediction"] == 1
    assert payload["model_name"] == "ids-rf"
    assert payload["model_version"] == "2"


def test_inference_rejects_invalid_flow_and_logs_to_dead_letter() -> None:
    invalid_flow = {"src_ip": "", "dst_port": "99999"}
    client = FakeRedisStreamClient([("2-0", invalid_flow)])
    worker = InferenceWorker(client=client, model=FakeModel())

    stats = worker.run_once()
    assert stats == {"classified": 0, "rejected": 1}
    assert len(client.published) == 1
    assert client.published[0][0] == INVALID_STREAM
    assert len(client.acked) == 1
