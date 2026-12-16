"""Transformacao de eventos eve.json do Suricata para o contrato PET-IDS."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def parse_suricata_timestamp(ts: str | None) -> float:
    """Converte timestamp ISO-8601 do Suricata para epoch em segundos."""
    if not ts:
        return 0.0
    normalized = ts.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    elif len(normalized) >= 5 and normalized[-5] in ("+", "-") and ":" not in normalized[-5:]:
        normalized = normalized[:-2] + ":" + normalized[-2:]
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return 0.0


def _safe_div(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator > 0 else 0.0


def transform_flow_event(event: dict[str, Any]) -> dict[str, Any] | None:
    """Transforma um evento `flow` do eve.json nas colunas do contrato."""
    if event.get("event_type") != "flow":
        return None

    flow = event.get("flow") or {}
    src_ip = str(event.get("src_ip") or "")
    dst_ip = str(event.get("dest_ip") or event.get("dst_ip") or "")
    src_port = int(event.get("src_port") or 0)
    dst_port = int(event.get("dest_port") or event.get("dst_port") or 0)

    stime = parse_suricata_timestamp(flow.get("start") or event.get("timestamp"))
    ltime = parse_suricata_timestamp(flow.get("end") or event.get("timestamp"))
    dur = max(0.0, ltime - stime) if (stime > 0 and ltime >= stime) else 0.0

    sbytes = int(flow.get("bytes_toserver") or 0)
    dbytes = int(flow.get("bytes_toclient") or 0)
    spkts = int(flow.get("pkts_toserver") or 0)
    dpkts = int(flow.get("pkts_toclient") or 0)

    is_sm_ips_ports = 1 if (src_ip == dst_ip and src_port == dst_port and src_ip != "") else 0

    return {
        "flow_id": str(event.get("flow_id") or ""),
        "timestamp": str(event.get("timestamp") or ""),
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "stime": stime,
        "ltime": ltime,
        "proto": str(event.get("proto") or "unknown").upper(),
        "state": str(flow.get("state") or "unknown").lower(),
        "service": str(event.get("app_proto") or "unknown").lower(),
        "dur": round(dur, 6),
        "sbytes": sbytes,
        "dbytes": dbytes,
        "spkts": spkts,
        "dpkts": dpkts,
        "sload": round(_safe_div(float(sbytes), dur), 6),
        "dload": round(_safe_div(float(dbytes), dur), 6),
        "smeansz": round(_safe_div(float(sbytes), float(spkts)), 6),
        "dmeansz": round(_safe_div(float(dbytes), float(dpkts)), 6),
        "is_sm_ips_ports": is_sm_ips_ports,
    }


def transform_alert_event(event: dict[str, Any]) -> dict[str, Any] | None:
    """Transforma um evento `alert` do eve.json para o stream de alertas."""
    if event.get("event_type") != "alert":
        return None

    alert = event.get("alert") or {}
    return {
        "flow_id": str(event.get("flow_id") or ""),
        "timestamp": str(event.get("timestamp") or ""),
        "src_ip": str(event.get("src_ip") or ""),
        "src_port": int(event.get("src_port") or 0),
        "dst_ip": str(event.get("dest_ip") or event.get("dst_ip") or ""),
        "dst_port": int(event.get("dest_port") or event.get("dst_port") or 0),
        "proto": str(event.get("proto") or "unknown").upper(),
        "service": str(event.get("app_proto") or "unknown").lower(),
        "signature_id": int(alert.get("signature_id") or 0),
        "signature": str(alert.get("signature") or ""),
        "category": str(alert.get("category") or ""),
        "severity": int(alert.get("severity") or 0),
        "action": str(alert.get("action") or "allowed"),
    }
