"""Testes unitarios para services/capture/capture_stream.py."""

import sys
import unittest
from unittest.mock import MagicMock, patch

# O redis e simulado so durante o import: os testes nao precisam da biblioteca.
with patch.dict(sys.modules, {"redis": MagicMock()}):
    from services.capture.capture_stream import build_row, normalize_proto, safe_div


class TestCaptureStream(unittest.TestCase):
    def test_normalize_proto(self) -> None:
        self.assertEqual(normalize_proto("6"), "TCP")
        self.assertEqual(normalize_proto("17"), "UDP")
        self.assertEqual(normalize_proto("tcp"), "TCP")
        self.assertEqual(normalize_proto(None), "")

    def test_safe_div(self) -> None:
        self.assertEqual(safe_div(10.0, 2.0), 5.0)
        self.assertEqual(safe_div(10.0, 0.0), 0.0)

    def test_build_row(self) -> None:
        event = {
            "event_type": "flow",
            "flow_id": 987654321,
            "src_ip": "192.168.1.10",
            "src_port": 12345,
            "dest_ip": "10.0.0.5",
            "dest_port": 80,
            "proto": "TCP",
            "app_proto": "http",
            "flow": {
                "state": "closed",
                "start": "2026-12-14T10:00:00+00:00",
                "end": "2026-12-14T10:00:02+00:00",
                "pkts_toserver": 4,
                "pkts_toclient": 2,
                "bytes_toserver": 400,
                "bytes_toclient": 200,
            },
        }
        row = build_row(event)
        self.assertEqual(row["flow_id"], "987654321")
        self.assertEqual(row["src_ip"], "192.168.1.10")
        self.assertEqual(row["dst_ip"], "10.0.0.5")
        self.assertEqual(row["proto"], "TCP")
        self.assertEqual(row["dur"], 2.0)
        self.assertEqual(row["sbytes"], 400)
        self.assertEqual(row["dbytes"], 200)
        self.assertEqual(row["sload"], 200.0)
        self.assertEqual(row["smeansz"], 100.0)
        self.assertEqual(row["is_sm_ips_ports"], 0)


if __name__ == "__main__":
    unittest.main()
