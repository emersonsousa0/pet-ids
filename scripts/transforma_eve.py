"""Transforma eventos de fluxo ('flow') do eve.json do Suricata em CSV.

Alinhado as colunas mapeaveis de docs/contracts/features_contract_v0.yaml e
as observacoes de docs/decisions/ADR-001-extrator.md. Colunas ausentes no flow
do eve.json ou dependentes de capturas bruta/merge/rotulacao (como sttl, swin,
stcpb, dtcpb, synack, ackdat, trans_depth, ct_state_ttl e Label) nao sao
forjadas pelo evento flow.
"""

import argparse
import csv
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

FIELDNAMES = [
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
    """Divide com seguranca contra zero ou valores invalidos."""
    if not den or den == 0:
        return 0.0
    return num / den


def build_row(event: dict[str, Any]) -> dict[str, Any]:
    """Mapeia um evento 'flow' do eve.json para o dicionario de colunas."""
    flow = event.get("flow")
    if not isinstance(flow, dict):
        flow = {}

    src_ip = str(event.get("src_ip") or "")
    dst_ip = str(event.get("dest_ip") or "")
    src_port = safe_int(event.get("src_port"), 0)
    dst_port = safe_int(event.get("dest_port"), 0)
    proto = str(event.get("proto") or "")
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

    same_endpoints = int(
        bool(src_ip) and src_ip == dst_ip and src_port == dst_port
    )

    return {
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


def transform_eve(input_path: Path, output_path: Path) -> tuple[int, int]:
    """Le um arquivo eve.json e grava o CSV de fluxos.

    Retorna (linhas_gravadas, linhas_json_invalidas).
    """
    rows_written = 0
    invalid_lines = 0
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with (
        input_path.open("r", encoding="utf-8") as infile,
        output_path.open("w", newline="", encoding="utf-8") as outfile,
    ):
        writer = csv.DictWriter(outfile, fieldnames=FIELDNAMES)
        writer.writeheader()

        for line_number, raw_line in enumerate(infile, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                invalid_lines += 1
                print(
                    f"Aviso: linha {line_number} com JSON invalido ignorada ({exc}).",
                    file=sys.stderr,
                )
                continue

            if not isinstance(event, dict) or event.get("event_type") != "flow":
                continue

            writer.writerow(build_row(event))
            rows_written += 1

    return rows_written, invalid_lines


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Transforma eventos de fluxo do eve.json em CSV para a IDS 12."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("/var/log/suricata/eve.json"),
        help="Caminho para o arquivo eve.json de entrada",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("/captures/features_teste_ids12.csv"),
        help="Caminho para o arquivo CSV de saida",
    )
    args = parser.parse_args()

    total, invalid = transform_eve(args.input, args.output)
    print(f"Linhas de fluxo convertidas: {total} -> {args.output}")
    if invalid:
        print(f"Linhas JSON invalidas ignoradas: {invalid}", file=sys.stderr)


if __name__ == "__main__":
    main()