from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[1]

TARGET = "Label"
RANDOM_STATE = 42
TEST_SIZE = 0.20

DATASET_FILENAMES = {
    "completo": "Dataset_completo.csv",
    "resumido": "Dataset_resumido.csv",
}

# Identificadores e timestamps removidos para evitar overfitting ao cenário/rede
COLUNAS_IDENTIFICADORAS = [
    "id",
    "srcip",
    "sport",
    "dstip",
    "dsport",
    "Stime",
    "Ltime",
]

# Colunas excluídas por serem constantes, apresentarem bug estrutural no CSV
# completo ou divergirem semanticamente / não serem reproduzíveis só com o eve.json
COLUNAS_EXCLUIDAS= [
    "is_sm_ips_ports",
    "trans_depth",
    "res_bdy_len",
    "sttl",
    "swin",
    "stcpb",
    "dtcpb",
    "synack",
    "ackdat",
    "ct_state_ttl",
    "service",
]

NUMERIC_FEATURES_INICIAIS = [
    "dur",
    "sbytes",
    "dbytes",
    "Sload",
    "Dload",
    "Spkts",
    "Dpkts",
    "smeansz",
    "dmeansz",
]

CATEGORICAL_FEATURES_INICIAIS = [
    "proto",
    "state",
]


def resolver_entrada(caminho_informado: Path | None, dataset: str) -> Path:
    """Localiza Dataset_completo.csv seguindo as convenções do repositório."""
    if caminho_informado is not None:
        return caminho_informado

    nome_arquivo = DATASET_FILENAMES[dataset]
    candidatos = [
        ROOT / "data" / nome_arquivo,
        ROOT / nome_arquivo,
    ]
    for candidato in candidatos:
        if candidato.exists():
            return candidato
    return candidatos[0]


def normalizar_proto_basico(valor: object) -> str:
    """Padroniza códigos numéricos e nomes textuais básicos de protocolo."""
    if pd.isna(valor):
        return "UNKNOWN"
    texto = str(valor).strip().upper()
    mapa = {
        "6": "TCP",
        "6.0": "TCP",
        "TCP": "TCP",
        "1": "ICMP",
        "1.0": "ICMP",
        "ICMP": "ICMP",
        "17": "UDP",
        "17.0": "UDP",
        "UDP": "UDP",
        "2": "IGMP",
        "2.0": "IGMP",
        "IGMP": "IGMP",
        "0": "UNKNOWN",
        "0.0": "UNKNOWN",
        "": "UNKNOWN",
        "58": "IPV6-ICMP",
        "58.0": "IPV6-ICMP",
        "IPV6-ICMP": "IPV6-ICMP",
        "NAN": "UNKNOWN",
        "NONE": "UNKNOWN",
    }
    return mapa.get(texto, texto)


def executar(input_path: Path | None, output_dir: Path, manifest_path: Path, dataset: str = "completo") -> None:
    caminho_csv = resolver_entrada(input_path, dataset)
    if not caminho_csv.exists():
        raise FileNotFoundError(f"Dataset {dataset} não encontrado: {caminho_csv}")

    df = pd.read_csv(caminho_csv, low_memory=False)
    df.columns = df.columns.str.strip()

    if TARGET not in df.columns:
        raise ValueError(f"Coluna alvo '{TARGET}' ausente em {caminho_csv}")

    df[TARGET] = pd.to_numeric(df[TARGET], errors="raise").astype(int)
    if not set(df[TARGET].unique()).issubset({0, 1}):
        raise ValueError("A coluna Label deve conter apenas valores binários 0 e 1.")

    features_selecionadas = NUMERIC_FEATURES_INICIAIS + CATEGORICAL_FEATURES_INICIAIS
    ausentes = [c for c in features_selecionadas if c not in df.columns]
    if ausentes:
        raise ValueError(f"Features obrigatórias ausentes no dataset: {ausentes}")

    df_trabalho = df[features_selecionadas + [TARGET]].copy()

    for col in NUMERIC_FEATURES_INICIAIS:
        df_trabalho[col] = pd.to_numeric(df_trabalho[col], errors="coerce")

    df_trabalho["proto"] = df_trabalho["proto"].apply(normalizar_proto_basico)
    df_trabalho["state"] = df_trabalho["state"].fillna("").astype(str).str.strip()
    df_trabalho.loc[df_trabalho["state"].isin(["", "nan", "NaN", "None"]), "state"] = "UNKNOWN"

    X = df_trabalho[features_selecionadas]
    y = df_trabalho[TARGET]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=TEST_SIZE,
        stratify=y,
        random_state=RANDOM_STATE,
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    treino_path = output_dir / "train_ids10.csv"
    teste_path = output_dir / "test_ids10.csv"

    train_df = X_train.copy()
    train_df[TARGET] = y_train
    test_df = X_test.copy()
    test_df[TARGET] = y_test

    train_df.to_csv(treino_path, index=False)
    test_df.to_csv(teste_path, index=False)

    colunas_presentes_removidas = [
        c for c in (COLUNAS_IDENTIFICADORAS + COLUNAS_EXCLUIDAS)
        if c in df.columns
    ]

    manifesto = {
        "task": "IDS 10",
        "etapa": "Escopo e Preparacao do Conjunto de Dados",
        "dataset_origem": str(caminho_csv.name),
        "total_registros_lidos": len(df),
        "formulacao": "binaria (0=benigno, 1=ataque)",
        "random_state": RANDOM_STATE,
        "test_size": TEST_SIZE,
        "features_numericas": NUMERIC_FEATURES_INICIAIS,
        "features_categoricas": CATEGORICAL_FEATURES_INICIAIS,
        "colunas_removidas_ou_excluidas": colunas_presentes_removidas,
        "treino": {
            "registros": len(train_df),
            "distribuicao_label": {str(k): int(v) for k, v in y_train.value_counts().sort_index().items()},
        },
        "teste": {
            "registros": len(test_df),
            "distribuicao_label": {str(k): int(v) for k, v in y_test.value_counts().sort_index().items()},
        },
    }

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifesto, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"=== ETAPA 1 CONCLUÍDA (IDS 10 | dataset={dataset}) ===")
    print(f"Total de registros : {len(df)}")
    print(f"Treino ({1 - TEST_SIZE:.0%})     : {len(train_df)} -> {treino_path}")
    print(f"Teste  ({TEST_SIZE:.0%})     : {len(test_df)} -> {teste_path}")
    print(f"Manifesto salvo em : {manifest_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepara o split estratificado do dataset completo para a tarefa IDS 10."
    )
    parser.add_argument(
        "--dataset",
        choices=["completo", "resumido"],
        default="completo",
        help="Dataset de origem a ser preparado (padrão: completo).",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Caminho para o CSV de entrada (padrão: data/ ou raiz do repo).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Diretório de saída dos splits (padrão: data/processed/ids10 ou ids10_resumido).",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Caminho do arquivo JSON de auditoria do split.",
    )
    args = parser.parse_args()

    sufixo = "" if args.dataset == "completo" else "_resumido"
    output_dir = args.output_dir or (ROOT / "data" / "processed" / f"ids10{sufixo}")
    manifest_path = args.manifest or (
        ROOT / "docs" / "metrics" / "ids-10" / "splits" / f"ids10{sufixo}_split_manifest.json"
    )
    
    executar(args.input, output_dir, manifest_path, dataset=args.dataset)


if __name__ == "__main__":
    main()