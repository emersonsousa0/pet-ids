"""Serviço de captura (PCAP ou interface ao vivo) com Suricata e Redis Streams."""

from __future__ import annotations

import csv
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import redis

FIELDNAMES = [
    "flow_id",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "proto",
    "stime",
    "ltime",
    "dur",
    "state",
    "service",
    "sbytes",
    "dbytes",
    "spkts",
    "dpkts",
    "sload",
    "dload",
    "smeansz",
    "dmeansz",
    "is_sm_ips_ports",
    "Label",
]

PROTO_MAP = {
    "1": "ICMP",
    "2": "IGMP",
    "6": "TCP",
    "17": "UDP",
    "58": "IPv6-ICMP",
}


def normalize_proto(value: Any) -> str:
    """Normaliza código numérico ou nome de protocolo para texto conforme contrato v0."""
    if value is None:
        return ""
    raw = str(value).strip()
    if not raw or raw in {"0", "0.0"}:
        return ""
    if raw in PROTO_MAP:
        return PROTO_MAP[raw]
    return raw.upper()


def parse_iso_seconds(ts: Any) -> float | None:
    """Converte timestamp ISO-8601 do Suricata para epoch em segundos."""
    if not ts or not isinstance(ts, str):
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(ts, fmt).timestamp()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(ts).timestamp()
    except ValueError:
        return None


def safe_int(value: Any, default: int = 0) -> int:
    """Converte valor para inteiro com fallback seguro."""
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(float(value))
    except (ValueError, TypeError):
        return default


def safe_div(num: float, den: float) -> float:
    """Divide com segurança contra zero ou valores inválidos."""
    if not den or den == 0:
        return 0.0
    return num / den


def build_row(event: dict[str, Any]) -> dict[str, Any]:
    """Mapeia um evento 'flow' do eve.json para as colunas do contrato."""
    flow = event.get("flow")
    if not isinstance(flow, dict):
        flow = {}

    src_ip = str(event.get("src_ip") or "")
    dst_ip = str(event.get("dest_ip") or "")
    src_port = safe_int(event.get("src_port"), 0)
    dst_port = safe_int(event.get("dest_port"), 0)
    proto = normalize_proto(event.get("proto"))
    state = str(flow.get("state") or "")
    service = str(event.get("app_proto") or "")

    start_ts = parse_iso_seconds(flow.get("start"))
    end_ts = parse_iso_seconds(flow.get("end"))
    dur = (
        max(0.0, end_ts - start_ts)
        if (start_ts is not None and end_ts is not None)
        else 0.0
    )

    spkts = safe_int(flow.get("pkts_toserver"), 0)
    dpkts = safe_int(flow.get("pkts_toclient"), 0)
    sbytes = safe_int(flow.get("bytes_toserver"), 0)
    dbytes = safe_int(flow.get("bytes_toclient"), 0)

    sload = safe_div(sbytes, dur) if dur > 0 else 0.0
    dload = safe_div(dbytes, dur) if dur > 0 else 0.0
    smeansz = safe_div(sbytes, spkts) if spkts > 0 else 0.0
    dmeansz = safe_div(dbytes, dpkts) if dpkts > 0 else 0.0

    same_endpoints = int(bool(src_ip) and src_ip == dst_ip and src_port == dst_port)

    return {
        "flow_id": str(event.get("flow_id") or ""),
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
        "stime": f"{start_ts:.6f}" if start_ts is not None else "",
        "ltime": f"{end_ts:.6f}" if end_ts is not None else "",
        "dur": round(dur, 6),
        "state": state,
        "service": service,
        "sbytes": sbytes,
        "dbytes": dbytes,
        "spkts": spkts,
        "dpkts": dpkts,
        "sload": round(sload, 4),
        "dload": round(dload, 4),
        "smeansz": round(smeansz, 4),
        "dmeansz": round(dmeansz, 4),
        "is_sm_ips_ports": same_endpoints,
        "Label": "",
    }


def write_csv_snapshot(rows: list[dict[str, Any]], csv_path: Path) -> None:
    """Grava opcionalmente um snapshot CSV quando CSV_OUTPUT é informado."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as outfile:
        writer = csv.DictWriter(outfile, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)


def connect_redis(redis_url: str, retries: int = 20, delay: float = 1.0) -> redis.Redis:
    """Conecta ao Redis aguardando disponibilidade se necessário."""
    last_exc: Exception | None = None
    for _ in range(retries):
        try:
            client = redis.Redis.from_url(redis_url, decode_responses=True)
            client.ping()
            return client
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            time.sleep(delay)
    raise RuntimeError(f"Não foi possível conectar ao Redis em {redis_url}: {last_exc}")


def publish_row(
    client: redis.Redis,
    stream: str,
    row: dict[str, Any],
    maxlen: int | None,
) -> str:
    """Publica um registro no Redis Streams via XADD."""
    payload = {
        col: ("" if row.get(col) is None else str(row.get(col))) for col in FIELDNAMES
    }
    kwargs: dict[str, Any] = {}
    if maxlen and maxlen > 0:
        kwargs["maxlen"] = maxlen
        kwargs["approximate"] = True
    return str(client.xadd(name=stream, fields=payload, **kwargs))


def build_suricata_cmd(
    mode: str, pcap_path: Path, iface: str, log_dir: Path
) -> list[str]:
    """Monta o comando do Suricata para replay de PCAP ou captura ao vivo."""
    if mode == "pcap":
        if not pcap_path.exists():
            raise FileNotFoundError(f"Arquivo PCAP não encontrado: {pcap_path}")
        return ["suricata", "-r", str(pcap_path), "-l", str(log_dir)]
    if mode == "live":
        return ["suricata", "-i", iface, "-l", str(log_dir)]
    raise ValueError(f"CAPTURE_MODE inválido: {mode!r} (use 'pcap' ou 'live')")


def tail_and_publish(
    eve_path: Path,
    client: redis.Redis,
    stream: str,
    maxlen: int | None,
    poll_interval: float,
    proc: subprocess.Popen[str] | None = None,
    csv_output: Path | None = None,
) -> int:
    """Lê incrementalmente o eve.json e publica eventos 'flow' no Redis Streams."""
    published = 0
    collected_rows: list[dict[str, Any]] = []
    offset = 0
    line_num = 0

    while True:
        if eve_path.exists():
            size = eve_path.stat().st_size
            if size < offset:
                offset = 0
                line_num = 0

            with eve_path.open("r", encoding="utf-8") as infile:
                infile.seek(offset)
                for raw_line in infile:
                    line_num += 1
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError as exc:
                        print(
                            f"Aviso: linha {line_num} com JSON inválido ignorada ({exc}).",
                            file=sys.stderr,
                        )
                        continue

                    if isinstance(event, dict) and event.get("event_type") == "flow":
                        row = build_row(event)
                        entry_id = publish_row(client, stream, row, maxlen)
                        published += 1
                        if csv_output is not None:
                            collected_rows.append(row)
                        print(
                            f"[stream={stream}] id={entry_id} "
                            f"{row['src_ip']}:{row['src_port']} -> "
                            f"{row['dst_ip']}:{row['dst_port']} ({row['proto']})"
                        )
                offset = infile.tell()

        proc_done = proc is not None and proc.poll() is not None
        if proc_done:
            if not eve_path.exists() or eve_path.stat().st_size <= offset:
                break
        else:
            time.sleep(poll_interval)

    if csv_output is not None:
        write_csv_snapshot(collected_rows, csv_output)

    return published


def main() -> None:
    mode = os.getenv("CAPTURE_MODE", "pcap").strip().lower()
    pcap_path = Path(os.getenv("PCAP_PATH", "/data/pcap/sintetico_pareto.pcap"))
    iface = os.getenv("IFACE", "eth0").strip()
    log_dir = Path(os.getenv("SURICATA_LOG_DIR", "/var/log/suricata"))
    redis_url = os.getenv("REDIS_URL", "redis://redis:6379/0").strip()
    stream = os.getenv("REDIS_STREAM", "ids:flows").strip()
    maxlen_raw = os.getenv("REDIS_MAXLEN", "10000").strip()
    maxlen = int(maxlen_raw) if maxlen_raw else None
    poll_interval = float(os.getenv("POLL_INTERVAL", "0.5"))
    csv_raw = os.getenv("CSV_OUTPUT", "").strip()
    csv_output = Path(csv_raw) if csv_raw else None

    log_dir.mkdir(parents=True, exist_ok=True)
    eve_path = log_dir / "eve.json"

    # Remove eve.json anterior em execução limpa de PCAP para não republicar histórico antigo
    if mode == "pcap" and eve_path.exists():
        eve_path.unlink()

    client = connect_redis(redis_url)
    cmd = build_suricata_cmd(mode, pcap_path, iface, log_dir)
    print(f"Iniciando captura [modo={mode}] -> comando: {' '.join(cmd)}")
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )

    def _handle_signal(_signum: int, _frame: Any) -> None:
        if proc.poll() is None:
            proc.terminate()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        total = tail_and_publish(
            eve_path=eve_path,
            client=client,
            stream=stream,
            maxlen=maxlen,
            poll_interval=poll_interval,
            proc=proc,
            csv_output=csv_output,
        )
        rc = proc.wait()
        if mode == "pcap" and rc != 0:
            out = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"Suricata encerrou com código {rc}.\n{out}")
        print(f"Concluído. Eventos 'flow' publicados no stream '{stream}': {total}")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
