"""Manifesto de uma execucao do Suricata sobre um PCAP (IDS 14).

Registra o que e preciso para repetir a execucao com a mesma versao, a mesma
configuracao e as mesmas regras: versao/build do Suricata, imagem Docker, hash do
PCAP, do suricata.yaml e do suricata.rules, versao do ET Open, opcoes de linha de
comando, regras carregadas e contagem de eventos do eve.json.

Usa apenas a biblioteca padrao (Python 3.9, roda no contêiner do Suricata).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def sha256(caminho: Path) -> str | None:
    if not caminho.exists():
        return None
    h = hashlib.sha256()
    with caminho.open("rb") as arq:
        for bloco in iter(lambda: arq.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def saida_comando(comando: list[str]) -> str:
    try:
        return subprocess.run(
            comando, capture_output=True, text=True, check=False
        ).stdout.strip()
    except OSError:
        return ""


def build_info() -> dict[str, str]:
    versao = (
        saida_comando(["suricata", "-V"])
        .replace("This is Suricata version", "")
        .strip()
    )
    campos = {"versao": versao}
    for linha in saida_comando(["suricata", "--build-info"]).splitlines():
        if linha.startswith("Features:"):
            campos["features"] = linha.split(":", 1)[1].strip()
    return campos


def resumo_eve(caminho: Path) -> dict:
    tipos: Counter = Counter()
    ultimo_stats: dict = {}
    if caminho.exists():
        with caminho.open(encoding="utf-8") as arq:
            for linha in arq:
                if not linha.strip():
                    continue
                evento = json.loads(linha)
                tipos[evento.get("event_type")] += 1
                if evento.get("event_type") == "stats":
                    ultimo_stats = evento.get("stats", {})
    motores = ultimo_stats.get("detect", {}).get("engines", [])
    return {
        "eventos_por_tipo": dict(sorted(tipos.items(), key=lambda item: str(item[0]))),
        "regras_carregadas": sum(m.get("rules_loaded", 0) for m in motores),
        "regras_com_falha": sum(m.get("rules_failed", 0) for m in motores),
        "regras_ignoradas": sum(m.get("rules_skipped", 0) for m in motores),
        "pacotes_decodificados": ultimo_stats.get("decoder", {}).get("pkts"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--saida", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--regras", type=Path, required=True)
    parser.add_argument("--regras-lock", type=Path, required=True)
    parser.add_argument("--opcoes", required=True, help="opcoes passadas ao suricata")
    args = parser.parse_args()

    lock = {}
    if args.regras_lock.exists():
        lock = json.loads(args.regras_lock.read_text(encoding="utf-8"))

    manifesto = {
        "task": "IDS 14",
        "gerado_em": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "suricata": {
            **build_info(),
            "imagem_docker": os.environ.get("IDS_SURICATA_IMAGEM", "desconhecida"),
        },
        "configuracao": {
            "arquivo": str(args.config),
            "sha256": sha256(args.config),
            "opcoes_linha_de_comando": args.opcoes,
        },
        "regras": {
            "arquivo": str(args.regras),
            "sha256": sha256(args.regras),
            "lock": lock,
        },
        "pcap": {
            "arquivo": args.pcap.name,
            "bytes": args.pcap.stat().st_size,
            "sha256": sha256(args.pcap),
        },
        "eve": resumo_eve(args.saida / "eve.json"),
    }
    destino = args.saida / "execucao.json"
    destino.write_text(
        json.dumps(manifesto, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
