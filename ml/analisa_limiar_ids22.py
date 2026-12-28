
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import train_test_split

from pipeline_ids10 import (
    ALL_FEATURES,
    RANDOM_STATE,
    TARGET,
    construir_pipeline_random_forest,
)

ROOT = Path(__file__).resolve().parents[1]

DATA_PATH = ROOT / "data" / "processed" / "ids10" / "train_ids10.csv"
OUTPUT_DIR = ROOT / "docs" / "metrics" / "ids-22"

# Hipótese inicial de custo: perder um ataque custa cinco vezes
# mais do que gerar um falso positivo. Deve ser validada pela equipe.
CUSTO_FN = 5
CUSTO_FP = 1

VALIDATION_SIZE = 0.20

PARAMETROS_RF = {
    "n_estimators": 200,
    "min_samples_split": 5,
    "max_features": "log2",
    "max_depth": 10,
    "n_jobs": -1,
}


def carregar_dados() -> tuple[pd.DataFrame, pd.Series]:
    if not DATA_PATH.exists():
        raise FileNotFoundError(
            f"Arquivo de treino não encontrado: {DATA_PATH}\n"
            "Execute primeiro a preparação dos dados da IDS 10."
        )

    df = pd.read_csv(DATA_PATH, low_memory=False)

    colunas_necessarias = ALL_FEATURES + [TARGET]
    faltantes = [coluna for coluna in colunas_necessarias if coluna not in df.columns]

    if faltantes:
        raise ValueError(f"Colunas ausentes no conjunto de treino: {faltantes}")

    X = df[ALL_FEATURES].copy()
    y = pd.to_numeric(df[TARGET], errors="raise").astype(int)

    if set(y.unique()) != {0, 1}:
        raise ValueError("O conjunto precisa conter as duas classes: 0 e 1.")

    return X, y


def calcular_metricas(
    y_real: np.ndarray,
    scores: np.ndarray,
    limiar: float,
) -> dict:
    previsoes = (scores >= limiar).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_real,
        previsoes,
        labels=[0, 1],
    ).ravel()

    custo = CUSTO_FN * int(fn) + CUSTO_FP * int(fp)

    return {
        "limiar": float(limiar),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "custo_total": int(custo),
        "recall": float(tp / (tp + fn)) if tp + fn else 0.0,
        "precision": float(tp / (tp + fp)) if tp + fp else 0.0,
        "taxa_falsos_positivos": (
            float(fp / (fp + tn)) if fp + tn else 0.0
        ),
    }


def selecionar_limiar(
    y_real: np.ndarray,
    scores: np.ndarray,
) -> tuple[dict, list[dict]]:
    if scores.size == 0:
        raise ValueError("N?o ? poss?vel selecionar limiar sem scores.")

    if not np.isfinite(scores).all():
        raise ValueError("Os scores precisam ser valores num?ricos finitos.")

    # Inclui todos os pontos de decis?o poss?veis e o cen?rio
    # em que nenhum registro ? classificado como ataque.
    limiar_acima_maximo = np.nextafter(float(np.max(scores)), np.inf)

    candidatos = np.unique(
        np.concatenate(
            (
                [0.0],
                scores,
                [1.0, limiar_acima_maximo],
            )
        )
    )

    resultados = [
        calcular_metricas(y_real, scores, float(limiar))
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

    return melhor, resultados


def gerar_relatorio_ataques_perdidos(
    X_validacao: pd.DataFrame,
    y_real: pd.Series,
    scores: np.ndarray,
    limiar: float,
) -> pd.DataFrame:
    previsoes = (scores >= limiar).astype(int)

    perdidos = (y_real.to_numpy() == 1) & (previsoes == 0)

    relatorio = X_validacao.loc[perdidos].copy()
    relatorio.insert(0, "indice_validacao", X_validacao.index[perdidos])
    relatorio["Label"] = 1
    relatorio["score_ataque"] = scores[perdidos]
    relatorio["limiar_escolhido"] = limiar
    relatorio["motivo"] = (
        "Score abaixo do limiar escolhido pelo custo de FP e FN"
    )

    return relatorio


def main() -> None:
    print("=== IDS 22: SELEÇÃO DO LIMIAR ===")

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
    print(f"Ataques na validação: {(y_validacao == 1).sum()}")
    print(f"Benignos na validação: {(y_validacao == 0).sum()}")

    modelo = construir_pipeline_random_forest(PARAMETROS_RF)

    print("\nTreinando Random Forest...")
    modelo.fit(X_treino, y_treino)

    classificador = modelo.named_steps["classifier"]
    indice_ataque = int(np.where(classificador.classes_ == 1)[0][0])

    scores = modelo.predict_proba(X_validacao)[:, indice_ataque]
    y_real = y_validacao.to_numpy()

    melhor, resultados = selecionar_limiar(y_real, scores)

    relatorio = gerar_relatorio_ataques_perdidos(
        X_validacao,
        y_validacao,
        scores,
        melhor["limiar"],
    )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    caminho_metricas = OUTPUT_DIR / "ids22_threshold_metrics.json"
    caminho_perdidos = OUTPUT_DIR / "ids22_ataques_nao_detectados.csv"

    dados_saida = {
        "tarefa": "IDS 22 - Seleção de limiar e análise de ataques perdidos",
        "modelo": "Random Forest",
        "parametros": PARAMETROS_RF,
        "random_state": RANDOM_STATE,
        "validation_size": VALIDATION_SIZE,
        "registros_treino_interno": len(X_treino),
        "registros_validacao": len(X_validacao),
        "custo": {
            "falso_negativo": CUSTO_FN,
            "falso_positivo": CUSTO_FP,
            "justificativa": (
                "Hipótese provisória: um ataque não detectado custa "
                "cinco vezes mais que um falso alarme. "
                "A proporção precisa ser validada pela equipe."
            ),
        },
        "criterio_selecao": (
            "Menor custo total; em empate, menor FN, maior recall "
            "e maior limiar."
        ),
        "limiar_escolhido": melhor,
        "total_limiares_avaliados": len(resultados),
        "ataques_nao_detectados": len(relatorio),
        "origem_dos_dados": (
            "Divisão estratificada do conjunto train_ids10.csv. "
            "O conjunto test_ids10.csv não foi utilizado."
        ),
        "identificacao_registros": (
            "indice_validacao é o índice herdado do conjunto de treino; "
            "não representa um identificador original do fluxo."
        ),
    }

    with caminho_metricas.open("w", encoding="utf-8") as arquivo:
        json.dump(dados_saida, arquivo, indent=4, ensure_ascii=False)

    relatorio.to_csv(caminho_perdidos, index=False, encoding="utf-8-sig")

    print("\n=== RESULTADO DA SELEÇÃO ===")
    print(f"Limiar escolhido: {melhor['limiar']:.6f}")
    print(f"Falsos positivos: {melhor['fp']}")
    print(f"Falsos negativos: {melhor['fn']}")
    print(f"Recall: {melhor['recall']:.4f}")
    print(f"Precision: {melhor['precision']:.4f}")
    print(f"Custo total: {melhor['custo_total']}")
    print(f"Ataques não detectados: {len(relatorio)}")

    print("\nArquivos gerados:")
    print(caminho_metricas)
    print(caminho_perdidos)


if __name__ == "__main__":
    main()
