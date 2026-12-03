from __future__ import annotations

import argparse
import gc
import json
import time
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from pipeline_ids10 import (
    CATEGORICAL_FEATURES,
    RANDOM_STATE,
    calcular_scale_pos_weight,
    carregar_splits_ids10,
    construir_modelo_catboost,
    construir_pipeline_isolation_forest,
    construir_pipeline_lightgbm,
    construir_pipeline_random_forest,
    construir_pipeline_xgboost,
    preparar_dados_catboost,
)
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedShuffleSplit

ROOT = Path(__file__).resolve().parents[1]


def _amostrar_treino_final(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    max_rows: int | None,
) -> tuple[pd.DataFrame, pd.Series]:
    """Aplica subamostragem estratificada opcional para o ajuste final em CPU."""
    if max_rows is None or max_rows <= 0 or len(X_train) <= max_rows:
        return X_train, y_train

    splitter = StratifiedShuffleSplit(
        n_splits=1,
        train_size=max_rows,
        random_state=RANDOM_STATE,
    )
    idx_sub, _ = next(splitter.split(X_train, y_train))
    return (
        X_train.iloc[idx_sub].reset_index(drop=True),
        y_train.iloc[idx_sub].reset_index(drop=True),
    )


def _carregar_melhores_params(tuning_path: Path) -> dict[str, dict[str, Any]]:
    """Carrega os melhores hiperparâmetros salvos na Etapa 3, se existirem."""
    if not tuning_path.exists():
        return {}
    dados = json.loads(tuning_path.read_text(encoding="utf-8"))
    modelos = dados.get("modelos", {}) if isinstance(dados, dict) else {}
    out: dict[str, dict[str, Any]] = {}
    for chave, info in modelos.items():
        if isinstance(info, dict) and isinstance(info.get("best_params"), dict):
            out[chave] = info["best_params"]
    return out


def _calcular_metricas(
    nome_modelo: str,
    melhores_params: dict[str, Any],
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_scores: np.ndarray,
    train_seconds: float,
    inference_seconds: float,
) -> dict[str, Any]:
    """Calcula Recall, Precisão, F1, PR-AUC, FPR, matriz de confusão e tempos."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(v) for v in cm.ravel()]

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    recall = float(recall_score(y_true, y_pred, pos_label=1, zero_division=0))
    precision = float(precision_score(y_true, y_pred, pos_label=1, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, pos_label=1, zero_division=0))
    pr_auc = float(average_precision_score(y_true, y_scores))

    n_teste = len(y_true)
    ms_por_amostra = (inference_seconds / n_teste * 1000.0) if n_teste > 0 else 0.0

    return {
        "modelo": nome_modelo,
        "melhores_hiperparametros": json.dumps(melhores_params, ensure_ascii=False),
        "recall": round(recall, 4),
        "precisao": round(precision, 4),
        "f1_score": round(f1, 4),
        "pr_auc": round(pr_auc, 4),
        "fpr": round(fpr, 6),
        "fpr_pct": round(fpr * 100.0, 4),
        "tempo_treino_s": round(train_seconds, 2),
        "tempo_inferencia_s": round(inference_seconds, 4),
        "latencia_ms_por_fluxo": round(ms_por_amostra, 6),
        "matriz_confusao": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "matriz": cm.tolist(),
        },
    }


def _gerar_graficos(
    curvas_pr: dict[str, tuple[np.ndarray, np.ndarray, float]],
    matrizes: dict[str, np.ndarray],
    output_dir: Path,
    prefixo: str = "ids10",
    rotulo_dataset: str = "Dataset Completo",
) -> tuple[Path, Path]:
    """Gera gráfico comparativo de curvas Precision-Recall e painel de matrizes de confusão."""
    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. Curvas Precision-Recall sobrepostas
    fig, ax = plt.subplots(figsize=(9, 6))
    for nome, (prec, rec, auc_val) in curvas_pr.items():
        ax.plot(rec, prec, linewidth=2.0, label=f"{nome} (PR-AUC={auc_val:.4f})")

    ax.set_title(f"Curvas Precision-Recall no Conjunto de Teste (IDS 10 - {rotulo_dataset})", fontweight="bold")
    ax.set_xlabel("Recall (Sensibilidade)")
    ax.set_ylabel("Precisão (Precision)")
    ax.set_xlim(0.0, 1.02)
    ax.set_ylim(0.0, 1.05)
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend(loc="lower left")
    plt.tight_layout()

    pr_path = output_dir / f"{prefixo}_precision_recall_curves.png"
    plt.savefig(pr_path, dpi=150)
    plt.close(fig)

    # 2. Matrizes de confusão lado a lado
    nomes = list(matrizes.keys())
    n_modelos = len(nomes)
    cols = min(3, max(1, n_modelos))
    rows = int(np.ceil(n_modelos / cols))

    fig, axes = plt.subplots(rows, cols, figsize=(5 * cols, 4.2 * rows))
    axes_arr = np.atleast_1d(axes).ravel()

    for idx, nome in enumerate(nomes):
        disp = ConfusionMatrixDisplay(
            confusion_matrix=matrizes[nome],
            display_labels=["Benigno (0)", "Ataque (1)"],
        )
        disp.plot(ax=axes_arr[idx], colorbar=False, cmap="Blues")
        axes_arr[idx].set_title(nome, fontweight="bold")

    for idx in range(n_modelos, len(axes_arr)):
        axes_arr[idx].axis("off")

    plt.suptitle(f"Matrizes de Confusão no Conjunto de Teste (IDS 10 - {rotulo_dataset})", fontweight="bold")
    plt.tight_layout()

    cm_path = output_dir / f"{prefixo}_confusion_matrices.png"
    plt.savefig(cm_path, dpi=150)
    plt.close(fig)

    return pr_path, cm_path


def executar(
    data_dir: Path,
    tuning_path: Path,
    output_dir: Path,
    max_train_rows: int | None = 60000,
    n_jobs: int = 2,
    dataset: str = "completo"
) -> None:
    X_train_full, y_train_full, X_test, y_test = carregar_splits_ids10(data_dir)
    X_train, y_train = _amostrar_treino_final(X_train_full, y_train_full, max_train_rows)

    y_test_arr = y_test.to_numpy()
    melhores_params = _carregar_melhores_params(tuning_path)
    spw = calcular_scale_pos_weight(y_train)

    print("=== AVALIAÇÃO PADRONIZADA NO CONJUNTO DE TESTE (IDS 10) ===")
    print(f"Registros de treino usados : {len(X_train):,} (de {len(X_train_full):,})")
    print(f"Registros de teste (fixo)  : {len(X_test):,}")
    print(f"scale_pos_weight (treino)  : {spw:.4f}\n")

    resultados_detalhados: list[dict[str, Any]] = []
    curvas_pr: dict[str, tuple[np.ndarray, np.ndarray, float]] = {}
    matrizes: dict[str, np.ndarray] = {}

    # 1. Random Forest
    rf_params = dict(melhores_params.get("random_forest", {}))
    rf_params["n_jobs"] = n_jobs
    rf_pipe = construir_pipeline_random_forest(rf_params)

    t0 = time.perf_counter()
    rf_pipe.fit(X_train, y_train)
    t_treino_rf = time.perf_counter() - t0

    t0 = time.perf_counter()
    rf_pred = rf_pipe.predict(X_test)
    rf_scores = rf_pipe.predict_proba(X_test)[:, 1]
    t_inf_rf = time.perf_counter() - t0

    res_rf = _calcular_metricas(
        "Random Forest", rf_params, y_test_arr, rf_pred, rf_scores, t_treino_rf, t_inf_rf
    )
    resultados_detalhados.append(res_rf)
    curvas_pr["Random Forest"] = (
        *precision_recall_curve(y_test_arr, rf_scores)[:2],
        res_rf["pr_auc"],
    )
    matrizes["Random Forest"] = np.array(res_rf["matriz_confusao"]["matriz"])
    del rf_pipe
    gc.collect()

    # 2. XGBoost
    try:
        xgb_params = dict(melhores_params.get("xgboost", {}))
        xgb_params["n_jobs"] = n_jobs
        xgb_pipe = construir_pipeline_xgboost(scale_pos_weight=spw, params=xgb_params)

        t0 = time.perf_counter()
        xgb_pipe.fit(X_train, y_train)
        t_treino_xgb = time.perf_counter() - t0

        t0 = time.perf_counter()
        xgb_pred = xgb_pipe.predict(X_test)
        xgb_scores = xgb_pipe.predict_proba(X_test)[:, 1]
        t_inf_xgb = time.perf_counter() - t0

        res_xgb = _calcular_metricas(
            "XGBoost", xgb_params, y_test_arr, xgb_pred, xgb_scores, t_treino_xgb, t_inf_xgb
        )
        resultados_detalhados.append(res_xgb)
        curvas_pr["XGBoost"] = (
            *precision_recall_curve(y_test_arr, xgb_scores)[:2],
            res_xgb["pr_auc"],
        )
        matrizes["XGBoost"] = np.array(res_xgb["matriz_confusao"]["matriz"])
        del xgb_pipe
        gc.collect()
    except ImportError as exc:
        print(f"[XGBoost] Ignorado: {exc}")

    # 3. LightGBM
    try:
        lgbm_params = dict(melhores_params.get("lightgbm", {}))
        lgbm_params["n_jobs"] = n_jobs
        lgbm_pipe = construir_pipeline_lightgbm(scale_pos_weight=spw, params=lgbm_params)

        t0 = time.perf_counter()
        lgbm_pipe.fit(X_train, y_train)
        t_treino_lgbm = time.perf_counter() - t0

        t0 = time.perf_counter()
        lgbm_pred = lgbm_pipe.predict(X_test)
        lgbm_scores = lgbm_pipe.predict_proba(X_test)[:, 1]
        t_inf_lgbm = time.perf_counter() - t0

        res_lgbm = _calcular_metricas(
            "LightGBM",
            lgbm_params,
            y_test_arr,
            lgbm_pred,
            lgbm_scores,
            t_treino_lgbm,
            t_inf_lgbm,
        )
        resultados_detalhados.append(res_lgbm)
        curvas_pr["LightGBM"] = (
            *precision_recall_curve(y_test_arr, lgbm_scores)[:2],
            res_lgbm["pr_auc"],
        )
        matrizes["LightGBM"] = np.array(res_lgbm["matriz_confusao"]["matriz"])
        del lgbm_pipe
        gc.collect()
    except ImportError as exc:
        print(f"[LightGBM] Ignorado: {exc}")

    # 4. CatBoost
    try:
        cb_params = dict(melhores_params.get("catboost", {}))
        cb_params["thread_count"] = n_jobs
        cb_tr, cb_te = preparar_dados_catboost(X_train, X_test)
        cb_model = construir_modelo_catboost(cb_params)

        t0 = time.perf_counter()
        cb_model.fit(cb_tr, y_train, cat_features=CATEGORICAL_FEATURES)
        t_treino_cb = time.perf_counter() - t0

        t0 = time.perf_counter()
        cb_pred = cb_model.predict(cb_te).ravel().astype(int)
        cb_scores = cb_model.predict_proba(cb_te)[:, 1]
        t_inf_cb = time.perf_counter() - t0

        res_cb = _calcular_metricas(
            "CatBoost", cb_params, y_test_arr, cb_pred, cb_scores, t_treino_cb, t_inf_cb
        )
        resultados_detalhados.append(res_cb)
        curvas_pr["CatBoost"] = (
            *precision_recall_curve(y_test_arr, cb_scores)[:2],
            res_cb["pr_auc"],
        )
        matrizes["CatBoost"] = np.array(res_cb["matriz_confusao"]["matriz"])
        del cb_model, cb_tr, cb_te
        gc.collect()
    except ImportError as exc:
        print(f"[CatBoost] Ignorado: {exc}")

    # 5. Isolation Forest (semi-supervisionado: treinado apenas nos benignos y_train == 0)
    if_params = dict(melhores_params.get("isolation_forest", {}))
    if_params["n_jobs"] = n_jobs
    iso_pipe = construir_pipeline_isolation_forest(if_params)
    X_normais = X_train[y_train == 0]

    t0 = time.perf_counter()
    iso_pipe.fit(X_normais)
    t_treino_if = time.perf_counter() - t0

    t0 = time.perf_counter()
    raw_pred = iso_pipe.predict(X_test)
    # Converte: -1 (anomalia) -> 1 (ataque), 1 (normal) -> 0 (benigno)
    iso_pred = np.where(raw_pred == -1, 1, 0)
    # Pontuações mais negativas indicam maior anomalia; inverte sinal para PR-AUC
    iso_scores = -iso_pipe.decision_function(X_test)
    t_inf_if = time.perf_counter() - t0

    res_if = _calcular_metricas(
        "Isolation Forest",
        if_params,
        y_test_arr,
        iso_pred,
        iso_scores,
        t_treino_if,
        t_inf_if,
    )
    resultados_detalhados.append(res_if)
    curvas_pr["Isolation Forest"] = (
        *precision_recall_curve(y_test_arr, iso_scores)[:2],
        res_if["pr_auc"],
    )
    matrizes["Isolation Forest"] = np.array(res_if["matriz_confusao"]["matriz"])
    del iso_pipe, X_normais
    gc.collect()

    df_tabela = pd.DataFrame(
        [
            {
                "Modelo": r["modelo"],
                "Recall": r["recall"],
                "Precisão": r["precisao"],
                "F1-Score": r["f1_score"],
                "PR-AUC": r["pr_auc"],
                "FPR (%)": r["fpr_pct"],
                "Tempo Inferência (s)": r["tempo_inferencia_s"],
                "Latência (ms/fluxo)": r["latencia_ms_por_fluxo"],
                "Tempo Treino (s)": r["tempo_treino_s"],
            }
            for r in resultados_detalhados
        ]
    )

    print("=== TABELA COMPARATIVA NO CONJUNTO DE TESTE (IDS 10) ===")
    print(df_tabela.to_string(index=False))

    sufixo = "" if dataset == "completo" else "_resumido"
    prefixo = f"ids10{sufixo}"
    rotulo_dataset = "Dataset Completo" if dataset == "completo" else "Dataset Resumido"

    output_dir.mkdir(parents=True, exist_ok=True)
    csv_path = output_dir / f"{prefixo}_avaliacao_teste.csv"
    json_path = output_dir / f"{prefixo}_avaliacao_teste.json"

    df_tabela.to_csv(csv_path, index=False)
    json_path.write_text(
        json.dumps(
            {
                "task": "IDS 10",
                "etapa": "Avaliacao Padronizada no Mesmo Conjunto de Teste",
                "dataset_modo": dataset,
                "registros_treino_usados": len(X_train),
                "registros_teste": len(X_test),
                "resultados": resultados_detalhados,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    pr_path, cm_path = _gerar_graficos(curvas_pr, matrizes, output_dir, prefixo=prefixo, rotulo_dataset=rotulo_dataset)

    print("\nArtefatos gerados:")
    print(f"  Tabela CSV     : {csv_path}")
    print(f"  Relatório JSON : {json_path}")
    print(f"  Curvas PR      : {pr_path}")
    print(f"  Matrizes Conf. : {cm_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Avalia os 5 modelos da IDS 10 no mesmo conjunto de teste."
    )
    parser.add_argument(
        "--dataset",
        choices=["completo", "resumido"],
        default="completo",
        help="Dataset alvo da avaliação (padrão: completo).",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Diretório com train_ids10.csv e test_ids10.csv.",
    )
    parser.add_argument(
        "--tuning-file",
        type=Path,
        default=None,
        help="JSON com os melhores hiperparâmetros.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "docs" / "metrics"/ "ids-10" / "avaliacao",
        help="Diretório para salvar tabela, JSON e gráficos de avaliação.",
    )
    parser.add_argument(
        "--max-train-rows",
        type=int,
        default=60000,
        help="Limite opcional de linhas estratificadas para o treino final (padrão: 60.000). Use 0 para todas.",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Se informado, treina em 100%% de train_ids10.csv.",
    )
    parser.add_argument(
        "--n-jobs",
        type=int,
        default=2,
        help="Número de processos/threads (padrão: 2).",
    )
    args = parser.parse_args()

    sufixo = "" if args.dataset == "completo" else "_resumido"
    data_dir = args.data_dir or (ROOT / "data" / "processed" / f"ids10{sufixo}")
    tuning_path = args.tuning_file or (
        ROOT / "docs" / "metrics" / "ids-10" / "tuning" / f"ids10{sufixo}_tuning_results.json"
    )

    max_rows = None if args.full or args.max_train_rows == 0 else args.max_train_rows
    executar(
        data_dir=data_dir,
        tuning_path=tuning_path,
        output_dir=args.output_dir,
        max_train_rows=max_rows,
        n_jobs=args.n_jobs,
        dataset=args.dataset
    )


if __name__ == "__main__":
    main()