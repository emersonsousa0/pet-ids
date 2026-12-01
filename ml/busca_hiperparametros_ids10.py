from __future__ import annotations

import argparse
import gc
import json
import time
from pathlib import Path
from typing import Any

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
from sklearn.metrics import average_precision_score
from sklearn.model_selection import (
    RandomizedSearchCV,
    StratifiedKFold,
    StratifiedShuffleSplit,
)

ROOT = Path(__file__).resolve().parents[1]


def _amostrar_treino(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    max_rows: int | None,
) -> tuple[pd.DataFrame, pd.Series]:
    """Aplica subamostragem estratificada opcional para manter integridade da distribuição."""
    if max_rows is None or max_rows <= 0 or len(X_train) <= max_rows:
        return X_train, y_train

    splitter = StratifiedShuffleSplit(
        n_splits=1,
        train_size=max_rows,
        random_state=RANDOM_STATE,
    )
    idx_sub, _ = next(splitter.split(X_train, y_train))
    X_sub = X_train.iloc[idx_sub].reset_index(drop=True)
    y_sub = y_train.iloc[idx_sub].reset_index(drop=True)
    return X_sub, y_sub


def _salvar_checkpoint(output_path: Path, payload: dict[str, Any]) -> None:
    """Salva os resultados incrementalmente para proteger o progresso contra falhas ou cancelamento."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _tunear_estimador_sklearn(
    nome: str,
    estimator: Any,
    param_distributions: dict[str, list[Any]],
    X_train: pd.DataFrame,
    y_train: pd.Series,
    cv: StratifiedKFold,
    n_iter: int,
    n_jobs: int = 2,
) -> dict[str, Any]:
    """Executa RandomizedSearchCV com paralelismo controlado otimizando PR-AUC."""
    print(f"\n---> [{nome}] Iniciando RandomizedSearchCV ({n_iter} iterações, cv={cv.get_n_splits()}, n_jobs={n_jobs})...")
    inicio = time.perf_counter()
    search = RandomizedSearchCV(
        estimator=estimator,
        param_distributions=param_distributions,
        n_iter=n_iter,
        scoring="average_precision",
        cv=cv,
        random_state=RANDOM_STATE,
        n_jobs=n_jobs,
        refit=True,
    )
    search.fit(X_train, y_train)
    duracao = time.perf_counter() - inicio

    best_params = {
        k.replace("classifier__", ""): v for k, v in search.best_params_.items()
    }
    print(
        f"[{nome}] Concluído em {duracao:.1f}s | Melhor PR-AUC (CV): {search.best_score_:.4f}\n"
        f"         Hiperparâmetros: {best_params}"
    )

    gc.collect()
    return {
        "best_cv_pr_auc": float(search.best_score_),
        "best_params": best_params,
        "tuning_seconds": round(duracao, 2),
    }


def _tunear_catboost(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    cv: StratifiedKFold,
    n_iter: int,
    rng: np.random.Generator,
    thread_count: int = 2,
) -> dict[str, Any]:
    """Busca aleatória com validação cruzada para CatBoost com cat_features nativo."""
    try:
        from catboost import CatBoostClassifier  # noqa: F401
    except ImportError as exc:
        print(f"[CatBoost] Ignorado (não instalado): {exc}")
        return {"skipped": True, "reason": str(exc)}

    print(f"\n---> [CatBoost] Iniciando busca aleatória ({n_iter} iterações, cv={cv.get_n_splits()}, threads={thread_count})...")
    inicio = time.perf_counter()
    espaco = {
        "iterations": [200, 300, 400, 500],
        "depth": [4, 6, 8],
        "learning_rate": [0.03, 0.1],
    }

    candidatos: list[dict[str, Any]] = []
    vistas: set[tuple[Any, ...]] = set()
    tentativas = 0
    max_tentativas = n_iter * 20
    while len(candidatos) < n_iter and tentativas < max_tentativas:
        tentativas += 1
        cfg = {
            "iterations": int(rng.choice(espaco["iterations"])),
            "depth": int(rng.choice(espaco["depth"])),
            "learning_rate": float(rng.choice(espaco["learning_rate"])),
        }
        chave = (cfg["iterations"], cfg["depth"], cfg["learning_rate"])
        if chave not in vistas:
            vistas.add(chave)
            candidatos.append(cfg)

    melhor_score = -1.0
    melhor_params: dict[str, Any] = {}

    for idx_cand, cfg in enumerate(candidatos, 1):
        t0_iter = time.perf_counter()
        scores_folds: list[float] = []
        for idx_tr, idx_va in cv.split(X_train, y_train):
            tr_prep, va_prep = preparar_dados_catboost(
                X_train.iloc[idx_tr],
                X_train.iloc[idx_va],
            )
            y_tr = y_train.iloc[idx_tr]
            y_va = y_train.iloc[idx_va]

            modelo_cfg = dict(cfg)
            modelo_cfg["thread_count"] = thread_count
            modelo = construir_modelo_catboost(modelo_cfg)
            modelo.fit(tr_prep, y_tr, cat_features=CATEGORICAL_FEATURES)
            probs = modelo.predict_proba(va_prep)[:, 1]
            scores_folds.append(float(average_precision_score(y_va, probs)))

            del modelo, tr_prep, va_prep
            gc.collect()

        media_score = float(np.mean(scores_folds))
        print(f"  [CatBoost] Cand {idx_cand}/{len(candidatos)}: PR-AUC={media_score:.4f} ({time.perf_counter() - t0_iter:.1f}s) -> {cfg}")
        if media_score > melhor_score:
            melhor_score = media_score
            melhor_params = cfg

    duracao = time.perf_counter() - inicio
    print(
        f"[CatBoost] Concluído em {duracao:.1f}s | Melhor PR-AUC (CV): {melhor_score:.4f}\n"
        f"           Hiperparâmetros: {melhor_params}"
    )
    gc.collect()
    return {
        "best_cv_pr_auc": melhor_score,
        "best_params": melhor_params,
        "tuning_seconds": round(duracao, 2),
    }


def _tunear_isolation_forest(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    cv: StratifiedKFold,
    n_iter: int,
    rng: np.random.Generator,
    n_jobs: int = 2,
) -> dict[str, Any]:
    """Busca aleatória em StratifiedKFold treinando IF apenas nos benignos (y == 0)."""
    print(f"\n---> [Isolation Forest] Iniciando busca semi-supervisionada ({n_iter} iterações, cv={cv.get_n_splits()})...")
    inicio = time.perf_counter()
    espaco = {
        "n_estimators": [100, 150, 200, 300],
        "max_samples": ["auto", 256, 512],
        "contamination": ["auto", 0.05, 0.085, 0.1],
    }

    candidatos: list[dict[str, Any]] = []
    vistas: set[tuple[Any, ...]] = set()
    tentativas = 0
    max_tentativas = n_iter * 20

    while len(candidatos) < n_iter and tentativas < max_tentativas:
        tentativas += 1
        n_est = int(rng.choice(espaco["n_estimators"]))
        ms_raw = rng.choice(espaco["max_samples"])
        ms: int | str = int(ms_raw) if str(ms_raw).isdigit() else str(ms_raw)
        ct_raw = rng.choice(espaco["contamination"])
        ct: float | str = (
            float(ct_raw)
            if str(ct_raw).replace(".", "", 1).isdigit()
            else str(ct_raw)
        )
        chave = (n_est, str(ms), str(ct))
        if chave not in vistas:
            vistas.add(chave)
            candidatos.append({
                "n_estimators": n_est,
                "max_samples": ms,
                "contamination": ct,
            })

    melhor_score = -1.0
    melhor_params: dict[str, Any] = {}

    for idx_cand, cfg in enumerate(candidatos, 1):
        t0_iter = time.perf_counter()
        scores_folds: list[float] = []
        for idx_tr, idx_va in cv.split(X_train, y_train):
            X_tr_fold = X_train.iloc[idx_tr]
            y_tr_fold = y_train.iloc[idx_tr]
            X_va_fold = X_train.iloc[idx_va]
            y_va_fold = y_train.iloc[idx_va]

            # Treina exclusivamente com tráfego normal (Label == 0)
            X_normais = X_tr_fold[y_tr_fold == 0]
            if len(X_normais) == 0:
                continue

            pipe_cfg = dict(cfg)
            pipe_cfg["n_jobs"] = n_jobs
            pipe = construir_pipeline_isolation_forest(pipe_cfg)
            pipe.fit(X_normais)

            # Pontuações mais negativas indicam anomalia. Inverte-se o sinal para que
            # anomalias tenham maior score, permitindo avaliar PR-AUC para a classe positiva (1=ataque)
            scores_anomalia = -pipe.decision_function(X_va_fold)
            scores_folds.append(float(average_precision_score(y_va_fold, scores_anomalia)))

            del pipe
            gc.collect()

        media_score = float(np.mean(scores_folds)) if scores_folds else -1.0
        print(f"  [Isolation Forest] Cand {idx_cand}/{len(candidatos)}: PR-AUC={media_score:.4f} ({time.perf_counter() - t0_iter:.1f}s) -> {cfg}")
        if media_score > melhor_score:
            melhor_score = media_score
            melhor_params = cfg

    duracao = time.perf_counter() - inicio
    print(
        f"[Isolation Forest] Concluído em {duracao:.1f}s | Melhor PR-AUC (CV): {melhor_score:.4f}\n"
        f"                   Hiperparâmetros: {melhor_params}"
    )
    gc.collect()
    return {
        "best_cv_pr_auc": melhor_score,
        "best_params": melhor_params,
        "tuning_seconds": round(duracao, 2),
    }


def executar(
    data_dir: Path,
    output_path: Path,
    n_iter: int = 8,
    n_splits: int = 5,
    max_train_rows: int | None = 60000,
    n_jobs: int = 2,
    modelos_selecionados: list[str] | None = None,
    dataset: str = "completo",
) -> None:
    X_train_full, y_train_full, _, _ = carregar_splits_ids10(data_dir)
    X_train, y_train = _amostrar_treino(
        X_train_full, y_train_full, max_train_rows
    )

    cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)
    rng = np.random.default_rng(RANDOM_STATE)
    spw = calcular_scale_pos_weight(y_train)

    if modelos_selecionados is None or len(modelos_selecionados) == 0:
        modelos_selecionados = ["rf", "xgb", "lgbm", "cb", "if"]

    print("=================================================================")
    print(f"           BUSCA DE HIPERPARÂMETROS OTIMIZADA (IDS 10 | {dataset.upper()})           ")
    print("=================================================================")
    print(f"Registros totais no treino CSV : {len(X_train_full):,}")
    print(f"Registros utilizados na busca  : {len(X_train):,} ({len(X_train)/len(X_train_full):.1%})")
    if max_train_rows and len(X_train) < len(X_train_full):
        print("  (Amostragem estratificada ativa para proteção de RAM e tempo de CPU.")
        print("   Use '--max-train-rows 0' ou '--full' se desejar rodar na base inteira)")
    print(f"Distribuição no treino de busca: Benignos={int((y_train==0).sum()):,} ({(y_train==0).mean():.1%}) | Ataques={int((y_train==1).sum()):,} ({(y_train==1).mean():.1%})")
    print(f"scale_pos_weight calculado     : {spw:.4f} (neg/pos)")
    print(f"Folds StratifiedKFold          : {n_splits}")
    print(f"Iterações por busca            : {n_iter}")
    print(f"Paralelismo controlado (n_jobs): {n_jobs}")
    print("Métrica de otimização          : average_precision (PR-AUC)")
    print(f"Modelos selecionados           : {', '.join(modelos_selecionados)}")
    print("=================================================================\n")

    # Carrega checkpoints existentes caso o usuário esteja continuando
    resultados: dict[str, Any] = {}
    if output_path.exists():
        try:
            dados_salvos = json.loads(output_path.read_text(encoding="utf-8"))
            if isinstance(dados_salvos, dict) and "modelos" in dados_salvos:
                resultados = dados_salvos["modelos"]
                print(f"Checkpoints prévios carregados de {output_path} ({len(resultados)} modelos existentes).")
        except (OSError, json.JSONDecodeError, TypeError):
            resultados = {}

    def atualizar_e_salvar() -> None:
        payload = {
            "task": "IDS 10",
            "etapa": "Estrategia de Busca de Hiperparametros",
            "dataset_modo": dataset,
            "random_state": RANDOM_STATE,
            "cv_splits": n_splits,
            "n_iter": n_iter,
            "n_jobs": n_jobs,
            "scoring": "average_precision",
            "registros_treino_total": len(X_train_full),
            "registros_treino_usados_na_busca": len(X_train),
            "scale_pos_weight": round(spw, 4),
            "modelos": resultados,
        }
        _salvar_checkpoint(output_path, payload)

    # 1. Random Forest
    if "rf" in modelos_selecionados:
        try:
            resultados["random_forest"] = _tunear_estimador_sklearn(
                nome="Random Forest",
                estimator=construir_pipeline_random_forest({"n_jobs": 1}),
                param_distributions={
                    "classifier__n_estimators": [100, 150, 200, 300],
                    "classifier__max_depth": [10, 20, None],
                    "classifier__min_samples_split": [2, 5, 10],
                    "classifier__max_features": ["sqrt", "log2"],
                },
                X_train=X_train,
                y_train=y_train,
                cv=cv,
                n_iter=n_iter,
                n_jobs=n_jobs,
            )
            atualizar_e_salvar()
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"[Random Forest] Erro durante tuning: {exc}")
            resultados["random_forest"] = {"error": str(exc)}
            atualizar_e_salvar()

    # 2. XGBoost
    if "xgb" in modelos_selecionados:
        try:
            resultados["xgboost"] = _tunear_estimador_sklearn(
                nome="XGBoost",
                estimator=construir_pipeline_xgboost(scale_pos_weight=spw, params={"n_jobs": 1}),
                param_distributions={
                    "classifier__n_estimators": [100, 200, 300, 400],
                    "classifier__max_depth": [4, 6, 8],
                    "classifier__learning_rate": [0.03, 0.1, 0.2],
                    "classifier__subsample": [0.8, 1.0],
                    "classifier__colsample_bytree": [0.8, 1.0],
                },
                X_train=X_train,
                y_train=y_train,
                cv=cv,
                n_iter=n_iter,
                n_jobs=n_jobs,
            )
            atualizar_e_salvar()
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"[XGBoost] Erro ou não instalado: {exc}")
            resultados["xgboost"] = {"skipped": True, "reason": str(exc)}
            atualizar_e_salvar()

    # 3. LightGBM
    if "lgbm" in modelos_selecionados:
        try:
            resultados["lightgbm"] = _tunear_estimador_sklearn(
                nome="LightGBM",
                estimator=construir_pipeline_lightgbm(scale_pos_weight=spw, params={"n_jobs": 1}),
                param_distributions={
                    "classifier__n_estimators": [100, 200, 300, 400],
                    "classifier__num_leaves": [31, 63, 127],
                    "classifier__learning_rate": [0.03, 0.1, 0.2],
                    "classifier__subsample_for_bin": [20000, 50000, 100000],
                },
                X_train=X_train,
                y_train=y_train,
                cv=cv,
                n_iter=n_iter,
                n_jobs=n_jobs,
            )
            atualizar_e_salvar()
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"[LightGBM] Erro ou não instalado: {exc}")
            resultados["lightgbm"] = {"skipped": True, "reason": str(exc)}
            atualizar_e_salvar()

    # 4. CatBoost
    if "cb" in modelos_selecionados:
        try:
            resultados["catboost"] = _tunear_catboost(
                X_train=X_train,
                y_train=y_train,
                cv=cv,
                n_iter=n_iter,
                rng=rng,
                thread_count=n_jobs,
            )
            atualizar_e_salvar()
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"[CatBoost] Erro durante tuning: {exc}")
            resultados["catboost"] = {"error": str(exc)}
            atualizar_e_salvar()

    # 5. Isolation Forest
    if "if" in modelos_selecionados:
        try:
            resultados["isolation_forest"] = _tunear_isolation_forest(
                X_train=X_train,
                y_train=y_train,
                cv=cv,
                n_iter=n_iter,
                rng=rng,
                n_jobs=n_jobs,
            )
            atualizar_e_salvar()
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"[Isolation Forest] Erro durante tuning: {exc}")
            resultados["isolation_forest"] = {"error": str(exc)}
            atualizar_e_salvar()

    atualizar_e_salvar()
    print("\n=================================================================")
    print(f"Busca finalizada com sucesso! Resultados salvos em: {output_path}")
    print("=================================================================\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Executa busca de hiperparâmetros otimizada com StratifiedKFold para a IDS 10."
    )
    parser.add_argument(
        "--dataset",
        choices=["completo", "resumido"],
        default="completo",
        help="Dataset alvo da busca (padrão: completo).",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Diretório com train_ids10.csv e test_ids10.csv.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho do JSON com melhores hiperparâmetros.",
    )
    parser.add_argument(
        "--n-iter",
        type=int,
        default=8,
        help="Número de combinações testadas por algoritmo (padrão: 8).",
    )
    parser.add_argument(
        "--n-splits",
        type=int,
        default=5,
        help="Número de folds do StratifiedKFold (padrão: 5).",
    )
    parser.add_argument(
        "--max-train-rows",
        type=int,
        default=60000,
        help="Limite de linhas estratificadas para tuning (padrão: 60.000). Use 0 para usar todas as linhas.",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Se informado, ignora o limite e usa 100%% das linhas de treino (294.413).",
    )
    parser.add_argument(
        "--n-jobs",
        type=int,
        default=2,
        help="Limite de processos/threads concorrentes para tuning (padrão: 2).",
    )
    parser.add_argument(
        "--models",
        nargs="+",
        choices=["rf", "xgb", "lgbm", "cb", "if"],
        default=["rf", "xgb", "lgbm", "cb", "if"],
        help="Modelos a tunar (escolha entre: rf xgb lgbm cb if. Padrão: todos).",
    )
    args = parser.parse_args()

    sufixo = "" if args.dataset == "completo" else "_resumido"
    data_dir = args.data_dir or (ROOT / "data" / "processed" / f"ids10{sufixo}")
    output_path = args.output or (
        ROOT / "docs" / "metrics" / "ids-10" / "tuning" / f"ids10{sufixo}_tuning_results.json"
    )

    max_rows = None if args.full or args.max_train_rows == 0 else args.max_train_rows

    executar(
        data_dir=data_dir,
        output_path=output_path,
        n_iter=args.n_iter,
        n_splits=args.n_splits,
        max_train_rows=max_rows,
        n_jobs=args.n_jobs,
        modelos_selecionados=args.models,
        dataset=args.dataset,
    )


if __name__ == "__main__":
    main()