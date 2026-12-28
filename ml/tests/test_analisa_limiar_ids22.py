from pathlib import Path
import sys

import numpy as np
import pandas as pd
import pytest

ML_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ML_DIR))

from analisa_limiar_ids22 import (
    calcular_metricas,
    gerar_relatorio_ataques_perdidos,
    selecionar_limiar,
)


def test_calcula_custo_com_falso_negativo_cinco_vezes_mais_caro():
    y_real = np.array([0, 0, 1, 1])
    scores = np.array([0.1, 0.8, 0.4, 0.9])

    metricas = calcular_metricas(y_real, scores, 0.5)

    assert metricas["tn"] == 1
    assert metricas["fp"] == 1
    assert metricas["fn"] == 1
    assert metricas["tp"] == 1
    assert metricas["custo_total"] == 6


def test_selecao_considera_cenario_sem_ataques_detectados():
    y_real = np.array([0, 1])
    scores = np.array([0.2, 1.0])

    melhor, resultados = selecionar_limiar(y_real, scores)

    cenario_sem_deteccoes = [
        item for item in resultados
        if item["tp"] == 0 and item["fp"] == 0
    ]

    assert cenario_sem_deteccoes
    assert melhor["custo_total"] == min(
        item["custo_total"] for item in resultados
    )


def test_selecao_escolhe_um_dos_limiares_de_menor_custo():
    y_real = np.array([0, 0, 1, 1])
    scores = np.array([0.1, 0.7, 0.6, 0.9])

    melhor, resultados = selecionar_limiar(y_real, scores)

    menor_custo = min(item["custo_total"] for item in resultados)

    assert melhor["custo_total"] == menor_custo


def test_relatorio_contem_somente_ataques_nao_detectados():
    X = pd.DataFrame(
        {
            "dur": [1.0, 2.0, 3.0],
            "proto": ["TCP", "UDP", "TCP"],
        },
        index=[10, 20, 30],
    )
    y_real = pd.Series([0, 1, 1], index=X.index)
    scores = np.array([0.2, 0.8, 0.4])

    relatorio = gerar_relatorio_ataques_perdidos(
        X, y_real, scores, 0.5
    )

    assert len(relatorio) == 1
    assert relatorio["indice_validacao"].tolist() == [30]
    assert relatorio["Label"].tolist() == [1]
    assert relatorio["score_ataque"].tolist() == [0.4]
    assert relatorio["limiar_escolhido"].tolist() == [0.5]
    assert relatorio["motivo"].str.contains("Score abaixo").all()


def test_selecao_rejeita_scores_vazios():
    with pytest.raises(ValueError):
        selecionar_limiar(np.array([]), np.array([]))


def test_selecao_rejeita_scores_nao_finitos():
    with pytest.raises(ValueError):
        selecionar_limiar(
            np.array([0, 1]),
            np.array([0.2, np.nan]),
        )

