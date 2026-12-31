"""Testes unitários do publicador de alertas do Suricata."""

import json
import tempfile
import unittest
from pathlib import Path

from services.suricata.publisher import (
    RedisStreamPublisher,
    process_eve_file,
    transform_alert,
)


class FakeRedisClient:
    """Cliente Redis falso para testes."""

    def __init__(self):
        self.messages = []

    def xadd(self, name, fields):
        self.messages.append((name, fields))
        return str(len(self.messages))


class TestSuricataPublisher(unittest.TestCase):
    def setUp(self):
        self.client = FakeRedisClient()
        self.publisher = RedisStreamPublisher(self.client)

        self.alert_event = {
            "event_type": "alert",
            "flow_id": 123,
            "timestamp": "2026-12-18T12:00:00.000000-0300",
            "src_ip": "192.168.1.10",
            "src_port": 45678,
            "dest_ip": "192.168.1.20",
            "dest_port": 80,
            "proto": "TCP",
            "app_proto": "http",
            "alert": {
                "signature_id": 1001,
                "signature": "ET MALWARE Test Alert",
                "category": "Malware",
                "severity": 2,
                "action": "allowed",
            },
        }

    def test_transform_alert(self):
        payload = transform_alert(self.alert_event)

        self.assertIsNotNone(payload)
        self.assertEqual(payload["source"], "regra")
        self.assertEqual(payload["service"], "http")
        self.assertEqual(payload["signature"], "ET MALWARE Test Alert")
        self.assertEqual(payload["src_ip"], "192.168.1.10")
        self.assertEqual(payload["dst_port"], 80)

    def test_transform_alert_without_app_proto(self):
        event = self.alert_event.copy()
        event.pop("app_proto")

        payload = transform_alert(event)

        self.assertIsNotNone(payload)
        self.assertIsNone(payload["service"])

    def test_ignore_non_alert_event(self):
        event = {"event_type": "flow"}

        self.assertIsNone(transform_alert(event))
        self.assertFalse(self.publisher.publish_event(event))
        self.assertEqual(len(self.client.messages), 0)

    def test_publish_alert_to_redis_stream(self):
        result = self.publisher.publish_event(self.alert_event)

        self.assertTrue(result)
        self.assertEqual(len(self.client.messages), 1)

        stream, fields = self.client.messages[0]
        self.assertEqual(stream, "ids:suricata_alerts")

        payload = json.loads(fields["payload"])
        self.assertEqual(payload["source"], "regra")
        self.assertEqual(payload["service"], "http")
        self.assertEqual(payload["signature"], "ET MALWARE Test Alert")

    def test_process_eve_file(self):
        events = [
            self.alert_event,
            {"event_type": "stats"},
            {"event_type": "flow"},
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            eve_path = Path(temp_dir) / "eve.json"
            eve_path.write_text(
                "\n".join(json.dumps(event) for event in events),
                encoding="utf-8",
            )

            counts = process_eve_file(eve_path, self.publisher)

        self.assertEqual(counts, {"alerts": 1, "ignored": 2})
        self.assertEqual(len(self.client.messages), 1)

    def test_missing_eve_file(self):
        with self.assertRaises(FileNotFoundError):
            process_eve_file(
                Path("arquivo_inexistente_eve.json"),
                self.publisher,
            )

    def test_deduplicate_repeated_alert(self):
        seen = set()

        def fake_sadd(_key: str, member: str) -> int:
            if member in seen:
                return 0
            seen.add(member)
            return 1

        self.client.sadd = fake_sadd
        event = {
            "event_type": "alert",
            "flow_id": 42,
            "timestamp": "2026-12-30T10:00:00+00:00",
            "src_ip": "10.0.0.1",
            "src_port": 1234,
            "dest_ip": "10.0.0.2",
            "dest_port": 80,
            "proto": "TCP",
            "alert": {"signature_id": 1001, "signature": "Test Rule"},
        }
        self.assertTrue(self.publisher.publish_event(event))
        self.assertFalse(self.publisher.publish_event(event))
        self.assertEqual(len(self.client.messages), 1)


if __name__ == "__main__":
    unittest.main()
