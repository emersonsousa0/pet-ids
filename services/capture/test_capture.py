"""Testes unitarios para o servico capture (IDS 16)."""

from __future__ import annotations

import json
from pathlib import Path

from services.capture.publisher import (
    ALERTS_STREAM,
    FLOWS_STREAM,
    RedisStreamPublisher,
    process_eve_file,
)
from services.capture.transformer import (
    parse_suricata_timestamp,
    transform_alert_event,
    transform_flow_event,
)


class FakeRedisClient:
    """Cliente Redis em memoria para validar chamadas XADD."""

    def __init__(self) -> None:
        self.messages: list[tuple[str, dict[str, str]]] = []

    def xadd(self, name: str, fields: dict[str, str]) -> str:
        self.messages.append((name, fields))
        return f"{len(self.messages)}-0"


def test_parse_suricata_timestamp() -> None:
    ts = parse_suricata_timestamp("2026-12-16T14:00:00.500000+0000")
    assert ts > 0
    assert parse_suricata_timestamp(None) == 0.0
    assert parse_suricata_timestamp("invalid") == 0.0


def test_transform_flow_event() -> None:
    event = {
        "timestamp": "2026-12-16T14:00:02.000000+0000",
        "flow_id": 987654321,
        "event_type": "flow",
        "src_ip": "192.168.56.101",
        "src_port": 54321,
        "dest_ip": "192.168.56.102",
        "dest_port": 80,
        "proto": "TCP",
        "app_proto": "http",
        "flow": {
            "pkts_toserver": 10,
            "pkts_toclient": 5,
            "bytes_toserver": 1000,
            "bytes_toclient": 500,
            "start": "2026-12-16T14:00:00.000000+0000",
            "end": "2026-12-16T14:00:02.000000+0000",
            "state": "closed",
        },
    }
    row = transform_flow_event(event)
    assert row is not None
    assert row["src_ip"] == "192.168.56.101"
    assert row["dst_ip"] == "192.168.56.102"
    assert row["dur"] == 2.0
    assert row["sbytes"] == 1000
    assert row["dbytes"] == 500
    assert row["spkts"] == 10
    assert row["dpkts"] == 5
    assert row["sload"] == 500.0
    assert row["dload"] == 250.0
    assert row["smeansz"] == 100.0
    assert row["dmeansz"] == 100.0
    assert row["is_sm_ips_ports"] == 0


def test_transform_alert_event() -> None:
    event = {
        "timestamp": "2026-12-16T14:00:01.000000+0000",
        "flow_id": 987654321,
        "event_type": "alert",
        "src_ip": "192.168.56.101",
        "src_port": 54321,
        "dest_ip": "192.168.56.102",
        "dest_port": 22,
        "proto": "TCP",
        "app_proto": "ssh",
        "alert": {
            "action": "allowed",
            "signature_id": 2001219,
            "signature": "ET SCAN Potential SSH Scan",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    }
    alert = transform_alert_event(event)
    assert alert is not None
    assert alert["signature_id"] == 2001219
    assert alert["severity"] == 2
    assert alert["dst_port"] == 22


def test_process_eve_file_publishes_flows_and_alerts(tmp_path: Path) -> None:
    eve_file = tmp_path / "eve.json"
    events = [
        {
            "timestamp": "2026-12-16T14:00:02.000000+0000",
            "flow_id": 1,
            "event_type": "flow",
            "src_ip": "10.0.0.1",
            "src_port": 1234,
            "dest_ip": "10.0.0.2",
            "dest_port": 80,
            "proto": "TCP",
            "flow": {"pkts_toserver": 2, "pkts_toclient": 1, "bytes_toserver": 200, "bytes_toclient": 100},
        },
        {
            "timestamp": "2026-12-16T14:00:02.000000+0000",
            "flow_id": 1,
            "event_type": "alert",
            "src_ip": "10.0.0.1",
            "src_port": 1234,
            "dest_ip": "10.0.0.2",
            "dest_port": 80,
            "proto": "TCP",
            "alert": {"signature_id": 100, "signature": "TEST", "category": "Test", "severity": 1},
        },
        {"timestamp": "2026-12-16T14:00:02.000000+0000", "event_type": "stats"},
    ]
    eve_file.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

    client = FakeRedisClient()
    publisher = RedisStreamPublisher(client)
    counts = process_eve_file(eve_file, publisher, follow=False)

    assert counts == {"flows": 1, "alerts": 1, "ignored": 1}
    assert len(client.messages) == 2
    assert client.messages[0][0] == FLOWS_STREAM
    assert client.messages[1][0] == ALERTS_STREAM
    assert json.loads(client.messages[0][1]["payload"])["src_ip"] == "10.0.0.1"
    assert json.loads(client.messages[1][1]["payload"])["signature_id"] == 100
