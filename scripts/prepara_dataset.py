#!/usr/bin/env python3
"""Preparação do dataset de fluxo para treinamento de ML (IDS 15.1).

Lê o dataset original (`data/Dataset_resumido.csv`) sem modificá-lo,
filtra os registros completos de fluxo de rede, remove identificadores e
colunas específicas de HTTP/constantes, aplica tratamentos mínimos
justificados e gera `data/Dataset_fluxo_ml.csv`.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

DEFAULT_INPUT = Path("data/Dataset_resumido.csv")
DEFAULT_OUTPUT = Path("data/Dataset_fluxo_ml.csv")

REMOVED_COLUMNS = {
    "is_sm_ips_ports": "Constante (valor 0 em 100% dos registros).",
    "trans_depth": "Específica de eventos HTTP (métodos); 100% nula nos registros de fluxo.",
    "res_bdy_len": "Contém caminhos/URLs HTTP; 100% nula nos registros de fluxo.",
    "srcip": "Identificador de IP de origem (evita overfitting de infraestrutura).",
    "dstip": "Identificador de IP de destino (evita overfitting de infraestrutura).",
    "sport": "Porta de origem (alta cardinalidade / identificador de sessão).",
    "dsport": "Porta de destino (identificador de sessão; nula em ICMP/IPv6-ICMP).",
    "Stime": "Timestamp de início (não é feature comportamental generalizável).",
    "Ltime": "Timestamp de fim (não é feature comportamental generalizável).",
}

FLOW_FEATURES = [
    "proto",
    "state",
    "service",
    "dur",
    "sbytes",
    "dbytes",
    "Sload",
    "Dload",
    "Spkts",
    "Dpkts",
    "smeansz",
    "dmeansz",
    "synack",
    "ackdat",
    "ct_state_ttl",
]

TARGET_COLUMN = "Label"


def prepare_flow_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """Filtra registros de fluxo e aplica tratamentos mínimos justificados."""
    if TARGET_COLUMN not in df.columns:
        raise ValueError(f"Coluna alvo '{TARGET_COLUMN}' não encontrada.")

    # Mantém apenas registros completos de fluxo de rede (exclui eventos HTTP e incompletos)
    flow_df = df[df["dur"].notna()].copy()

    selected_cols = FLOW_FEATURES + [TARGET_COLUMN]
    missing_cols = [c for c in selected_cols if c not in flow_df.columns]
    if missing_cols:
        raise ValueError(f"Colunas ausentes no dataset: {missing_cols}")

    flow_df = flow_df[selected_cols].copy()

    # synack e ackdat possuem apenas True e NaN (ausência do evento -> 0)
    for bool_col in ("synack", "ackdat"):
        flow_df[bool_col] = flow_df[bool_col].notna().astype("int64")

    # Valores ausentes em service e ct_state_ttl representam não aplicável / não identificado
    for cat_col in ("service", "ct_state_ttl"):
        flow_df[cat_col] = flow_df[cat_col].fillna("none").astype(str)

    flow_df[TARGET_COLUMN] = flow_df[TARGET_COLUMN].astype("int64")
    return flow_df


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepara dataset de fluxo para ML (IDS 15.1).")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT, help="Caminho do CSV original.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Caminho do CSV tratado.")
    args = parser.parse_args()

    df_raw = pd.read_csv(args.input, low_memory=False)
    df_flow = prepare_flow_dataset(df_raw)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    df_flow.to_csv(args.output, index=False)

    print(f"Original: {len(df_raw)} registros, {df_raw.shape[1]} colunas")
    print(f"Tratado:  {len(df_flow)} registros, {df_flow.shape[1]} colunas")
    print("Distribuição Label (original):", df_raw[TARGET_COLUMN].value_counts().to_dict())
    print("Distribuição Label (tratado): ", df_flow[TARGET_COLUMN].value_counts().to_dict())
    print(f"Arquivo gerado em: {args.output}")


if __name__ == "__main__":
    main()
