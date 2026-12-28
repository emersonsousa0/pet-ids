from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import train_test_split

from analisa_limiar_ids22 import (
    PARAMETROS_RF,
    RANDOM_STATE,
    VALIDATION_SIZE,
    carregar_dados,
)
from pipeline_ids10 import construir_pipeline_random_forest

ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = ROOT / "docs" / "metrics" / "ids-22"

CENARIOS_CUSTO = [
    {"custo_fn": 1, "custo_fp": 1},
    {"custo_fn": 2, "custo_fp": 1},
    {"custo_fn": 5, "custo_fp": 1},
    {"custo_fn": 10, "custo_fp": 1},
]


def calcular_metricas(
    y_real: np.ndarray,
    scores: np.ndarray,
    limiar: float,
    custo_fn: int,
    custo_fp: int,
) -> dict:
    previsoes = (scores >= limiar).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_real,
        previsoes,
        labels=[0, 1],
    ).ravel()

    return {
        "limiar": float(limiar),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "custo_total": int(custo_fn * fn + custo_fp * fp),
        "recall": float(tp / (tp + fn)) if tp + fn else 0.0,
        "precision": float(tp / (tp + fp)) if tp + fp else 0.0,
        "taxa_falsos_positivos": (
            float(fp / (fp + tn)) if fp + tn else 0.0
        ),
    }


def avaliar_cenario(
    y_real: np.ndarray,
    scores: np.ndarray,
    custo_fn: int,
    custo_fp: int,
) -> tuple[dict, int]:
    limiar_acima_maximo = np.nextafter(float(np.max(scores)), np.inf)

    candidatos = np.unique(
        np.concatenate(
            ([0.0], scores, [1.0, limiar_acima_maximo])
        )
    )

    resultados = [
        calcular_metricas(
            y_real,
            scores,
            float(limiar),
            custo_fn,
            custo_fp,
        )
        for limiar in candidatos
    ]

    melhor = min(
        resultados,
        key=lambda item: (
            item["custo_total"],
            item["fn"],
            -item["recall"],
            -item["limiar"],
        ),
    )

    return melhor, len(resultados)


def main() -> None:
    print("=== IDS 22: ANÁLISE DE SENSIBILIDADE DOS CUSTOS ===")

    X, y = carregar_dados()

    X_treino, X_validacao, y_treino, y_validacao = train_test_split(
        X,
        y,
        test_size=VALIDATION_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    print(f"Registros para treino interno: {len(X_treino)}")
    print(f"Registros para validação: {len(X_validacao)}")

    modelo = construir_pipeline_random_forest(PARAMETROS_RF)

    print("\nTreinando Random Forest uma única vez...")
    modelo.fit(X_treino, y_treino)

    classificador = modelo.named_steps["classifier"]
    indice_ataque = int(np.where(classificador.classes_ == 1)[0][0])

    scores = modelo.predict_proba(X_validacao)[:, indice_ataque]
    y_real = y_validacao.to_numpy()

    resultados = []

    for cenario in CENARIOS_CUSTO:
        custo_fn = cenario["custo_fn"]
        custo_fp = cenario["custo_fp"]

        melhor, total_limiares = avaliar_cenario(
            y_real,
            scores,
            custo_fn,
            custo_fp,
        )

        resultado = {
            "razao_fn_fp": f"{custo_fn}:1",
            "custo_fn": custo_fn,
            "custo_fp": custo_fp,
            **melhor,
            "limiares_avaliados": total_limiares,
        }

        resultados.append(resultado)

        print(
            f"\nCusto FN:FP = {custo_fn}:1"
            f"\n  Limiar: {melhor['limiar']:.6f}"
            f"\n  FP: {melhor['fp']}"
            f"\n  FN: {melhor['fn']}"
            f"\n  Recall: {melhor['recall']:.4f}"
            f"\n  Taxa de falsos positivos: "
            f"{melhor['taxa_falsos_positivos']:.4f}"
            f"\n  Custo total: {melhor['custo_total']}"
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    caminho_csv = OUTPUT_DIR / "ids22_analise_sensibilidade.csv"
    caminho_json = OUTPUT_DIR / "ids22_analise_sensibilidade.json"

    tabela = pd.DataFrame(resultados)
    tabela.to_csv(caminho_csv, index=False, encoding="utf-8-sig")

    dados_saida = {
        "tarefa": "IDS 22 - Análise de sensibilidade dos custos",
        "modelo": "Random Forest",
        "parametros": PARAMETROS_RF,
        "random_state": RANDOM_STATE,
        "validation_size": VALIDATION_SIZE,
        "registros_treino_interno": len(X_treino),
        "registros_validacao": len(X_validacao),
        "metodologia": (
            "Um único modelo foi treinado e os mesmos scores de validação "
            "foram utilizados para comparar todas as proporções de custo."
        ),
        "conjunto_teste_utilizado": False,
        "cenarios": resultados,
        "observacao": (
            "Os custos são hipóteses para análise de sensibilidade. "
            "A proporção operacional deve ser validada pela equipe."
        ),
    }

    with caminho_json.open("w", encoding="utf-8") as arquivo:
        json.dump(dados_saida, arquivo, indent=4, ensure_ascii=False)

    print("\nArquivos gerados:")
    print(caminho_csv)
    print(caminho_json)


if __name__ == "__main__":
    main()
