from pathlib import Path
import json

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from analisa_limiar_ids22 import (
    carregar_dados,
    VALIDATION_SIZE,
    PARAMETROS_RF,
    OUTPUT_DIR,
)
from pipeline_ids10 import (
    RANDOM_STATE,
    construir_pipeline_random_forest,
)

FEATURES_NUMERICAS = [
    "dur", "sbytes", "dbytes", "Sload", "Dload",
    "Spkts", "Dpkts", "smeansz", "dmeansz",
]

def main():
    X, y = carregar_dados()

    X_treino, X_validacao, y_treino, y_validacao = train_test_split(
        X,
        y,
        test_size=VALIDATION_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    print("Treinando modelo com a configuração original...")
    modelo = construir_pipeline_random_forest(PARAMETROS_RF)
    modelo.fit(X_treino, y_treino)

    classificador = modelo.named_steps["classifier"]
    indice_ataque = int(np.where(classificador.classes_ == 1)[0][0])
    scores = modelo.predict_proba(X_validacao)[:, indice_ataque]

    arquivo_json = OUTPUT_DIR / "ids22_threshold_metrics.json"
    metricas = json.loads(arquivo_json.read_text(encoding="utf-8-sig"))
    limiar = float(metricas["limiar_escolhido"]["limiar"])

    resultado = X_validacao.copy()
    resultado["Label"] = y_validacao.to_numpy()
    resultado["score"] = scores
    resultado["previsao"] = (scores >= limiar).astype(int)

    resultado["numericos_zerados"] = (
        resultado[FEATURES_NUMERICAS].eq(0).all(axis=1)
    )

    resultado["resultado"] = np.select(
        [
            (resultado["Label"] == 1) & (resultado["previsao"] == 0),
            (resultado["Label"] == 1) & (resultado["previsao"] == 1),
            (resultado["Label"] == 0) & (resultado["previsao"] == 1),
        ],
        ["FN", "TP", "FP"],
        default="TN",
    )

    print(f"\nLimiar utilizado: {limiar:.12f}")
    print(f"Registros analisados: {len(resultado)}")

    print("\n=== MATRIZ DE CONFUSÃO POR PROTOCOLO ===")
    print(pd.crosstab(
        [resultado["proto"], resultado["Label"]],
        resultado["resultado"],
        margins=True,
    ))

    print("\n=== RESULTADOS POR PROTOCOLO E PADRÃO NUMÉRICO ===")
    tabela = resultado.groupby(
        ["proto", "numericos_zerados", "Label", "resultado"],
        observed=True,
    ).size().unstack(fill_value=0)
    print(tabela.to_string())

    print("\n=== DETECÇÃO DOS ATAQUES COM NUMÉRICOS ZERADOS ===")
    ataques_zerados = resultado[
        (resultado["Label"] == 1) & resultado["numericos_zerados"]
    ]

    print(
        ataques_zerados.groupby("proto", observed=True)
        .agg(
            total=("previsao", "size"),
            detectados=("previsao", "sum"),
            taxa_deteccao=("previsao", "mean"),
        )
        .assign(
            taxa_deteccao=lambda df: (df["taxa_deteccao"] * 100).round(2)
        )
    )

    print("\n=== FALSOS POSITIVOS ENTRE BENIGNOS ZERADOS ===")
    benignos_zerados = resultado[
        (resultado["Label"] == 0) & resultado["numericos_zerados"]
    ]

    print(
        benignos_zerados.groupby("proto", observed=True)
        .agg(
            total=("previsao", "size"),
            falsos_positivos=("previsao", "sum"),
        )
    )

    print("\n=== CONFERÊNCIA DOS TOTAIS ===")
    print(resultado["resultado"].value_counts().sort_index())

    caminho = OUTPUT_DIR / "ids22_erros_por_protocolo.csv"
    resultado.to_csv(caminho, index=False, encoding="utf-8-sig")
    print(f"\nRelatório detalhado salvo em: {caminho}")

if __name__ == "__main__":
    main()
