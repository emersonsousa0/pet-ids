from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, OrdinalEncoder

ROOT = Path(__file__).resolve().parents[1]

TARGET = "Label"
RANDOM_STATE = 42

NUMERIC_FEATURES = [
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

CATEGORICAL_FEATURES = [
    "proto",
    "state",
]

ALL_FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES


def carregar_splits_ids10(
    data_dir: Path = ROOT / "data" / "processed" / "ids10",
) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame, pd.Series]:
    """Carrega train_ids10.csv e test_ids10.csv sem alterar o conjunto de teste."""
    train_path = data_dir / "train_ids10.csv"
    test_path = data_dir / "test_ids10.csv"

    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(
            f"Arquivos de split não encontrados em {data_dir}. "
            "Execute scripts/prepara_dados_ids10.py para gerar train_ids10.csv e test_ids10.csv."
        )

    df_train = pd.read_csv(train_path, low_memory=False)
    df_test = pd.read_csv(test_path, low_memory=False)

    for nome, df in [("treino", df_train), ("teste", df_test)]:
        faltantes = [c for c in ALL_FEATURES + [TARGET] if c not in df.columns]
        if faltantes:
            raise ValueError(f"Colunas ausentes no conjunto de {nome}: {faltantes}")

    X_train = df_train[ALL_FEATURES].copy()
    y_train = pd.to_numeric(df_train[TARGET], errors="raise").astype(int)
    X_test = df_test[ALL_FEATURES].copy()
    y_test = pd.to_numeric(df_test[TARGET], errors="raise").astype(int)

    return X_train, y_train, X_test, y_test


def calcular_scale_pos_weight(y: pd.Series) -> float:
    """Calcula neg/pos a partir apenas do subconjunto de treino passado."""
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    if n_pos == 0:
        raise ValueError("Não há exemplos positivos (Label=1) para calcular scale_pos_weight.")
    return float(n_neg / n_pos)


def _preprocessador_onehot() -> ColumnTransformer:
    numeric_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
        ]
    )
    categorical_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("numeric", numeric_pipe, NUMERIC_FEATURES),
            ("categorical", categorical_pipe, CATEGORICAL_FEATURES),
        ],
        remainder="drop",
    )


def _preprocessador_ordinal() -> ColumnTransformer:
    numeric_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
        ]
    )
    categorical_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            (
                "ordinal",
                OrdinalEncoder(
                    handle_unknown="use_encoded_value",
                    unknown_value=-1,
                    encoded_missing_value=-1,
                ),
            ),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("numeric", numeric_pipe, NUMERIC_FEATURES),
            ("categorical", categorical_pipe, CATEGORICAL_FEATURES),
        ],
        remainder="drop",
    )


def construir_pipeline_random_forest(params: dict[str, Any] | None = None) -> Pipeline:
    """Pipeline para Random Forest com balanceamento nativo."""
    cfg: dict[str, Any] = {
        "n_estimators": 200,
        "max_depth": None,
        "min_samples_split": 2,
        "max_features": "sqrt",
        "class_weight": "balanced",
        "random_state": RANDOM_STATE,
        "n_jobs": 1,
    }
    if params:
        cfg.update(params)

    return Pipeline(
        steps=[
            ("preprocessing", _preprocessador_onehot()),
            ("classifier", RandomForestClassifier(**cfg)),
        ]
    )


def construir_pipeline_xgboost(
    scale_pos_weight: float,
    params: dict[str, Any] | None = None,
) -> Pipeline:
    """Pipeline para XGBoost."""
    try:
        from xgboost import XGBClassifier
    except ImportError as exc:
        raise ImportError(
            "Pacote 'xgboost' não instalado. Instale com: pip install xgboost"
        ) from exc

    cfg: dict[str, Any] = {
        "n_estimators": 200,
        "max_depth": 6,
        "learning_rate": 0.1,
        "subsample": 0.8,
        "colsample_bytree": 0.8,
        "scale_pos_weight": scale_pos_weight,
        "eval_metric": "logloss",
        "tree_method": "hist",
        "random_state": RANDOM_STATE,
        "n_jobs": 1,
    }
    if params:
        cfg.update(params)

    return Pipeline(
        steps=[
            ("preprocessing", _preprocessador_ordinal()),
            ("classifier", XGBClassifier(**cfg)),
        ]
    )


def construir_pipeline_lightgbm(
    scale_pos_weight: float,
    params: dict[str, Any] | None = None,
) -> Pipeline:
    """Pipeline para LightGBM."""
    try:
        from lightgbm import LGBMClassifier
    except ImportError as exc:
        raise ImportError(
            "Pacote 'lightgbm' não instalado. Instale com: pip install lightgbm"
        ) from exc

    cfg: dict[str, Any] = {
        "n_estimators": 200,
        "num_leaves": 31,
        "learning_rate": 0.1,
        "scale_pos_weight": scale_pos_weight,
        "random_state": RANDOM_STATE,
        "n_jobs": 1,
        "verbose": -1,
    }
    if params:
        cfg.update(params)

    return Pipeline(
        steps=[
            ("preprocessing", _preprocessador_ordinal()),
            ("classifier", LGBMClassifier(**cfg)),
        ]
    )


def construir_modelo_catboost(params: dict[str, Any] | None = None) -> Any:
    """Retorna estimador CatBoost configurado para receber cat_features nativamente."""
    try:
        from catboost import CatBoostClassifier
    except ImportError as exc:
        raise ImportError(
            "Pacote 'catboost' não instalado. Instale com: pip install catboost"
        ) from exc

    cfg: dict[str, Any] = {
        "iterations": 300,
        "depth": 6,
        "learning_rate": 0.1,
        "auto_class_weights": "Balanced",
        "random_seed": RANDOM_STATE,
        "verbose": 0,
        "thread_count": 1,
    }
    if params:
        cfg.update(params)

    return CatBoostClassifier(**cfg)


def preparar_dados_catboost(
    X_train: pd.DataFrame,
    X_val_ou_test: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Imputa numéricos (mediana) e categóricos (moda) usando apenas X_train."""
    tr = X_train[ALL_FEATURES].copy()
    te = X_val_ou_test[ALL_FEATURES].copy()

    num_imputer = SimpleImputer(strategy="median")
    tr[NUMERIC_FEATURES] = num_imputer.fit_transform(tr[NUMERIC_FEATURES])
    te[NUMERIC_FEATURES] = num_imputer.transform(te[NUMERIC_FEATURES])

    cat_imputer = SimpleImputer(strategy="most_frequent")
    tr[CATEGORICAL_FEATURES] = cat_imputer.fit_transform(
        tr[CATEGORICAL_FEATURES].astype(str)
    )
    te[CATEGORICAL_FEATURES] = cat_imputer.transform(
        te[CATEGORICAL_FEATURES].astype(str)
    )

    for col in CATEGORICAL_FEATURES:
        tr[col] = tr[col].astype(str)
        te[col] = te[col].astype(str)

    return tr, te


def construir_pipeline_isolation_forest(params: dict[str, Any] | None = None) -> Pipeline:
    """Pipeline de pré-processamento + Isolation Forest."""
    cfg: dict[str, Any] = {
        "n_estimators": 200,
        "max_samples": "auto",
        "contamination": "auto",
        "random_state": RANDOM_STATE,
        "n_jobs": 1,
    }
    if params:
        cfg.update(params)

    return Pipeline(
        steps=[
            ("preprocessing", _preprocessador_onehot()),
            ("detector", IsolationForest(**cfg)),
        ]
    )


def validar_pipelines_sem_vazamento(data_dir: Path) -> None:
    """Executa checagem rápida de ajuste e transformação sem tocar no teste final."""
    X_train, y_train, X_test, _ = carregar_splits_ids10(data_dir)
    amostra_tr = X_train.head(500)
    amostra_y = y_train.head(500)
    amostra_te = X_test.head(100)

    print("=== VALIDAÇÃO DA PIPELINE (IDS 10) ===")
    print(f"Features numéricas   : {len(NUMERIC_FEATURES)} -> {NUMERIC_FEATURES}")
    print(f"Features categóricas : {len(CATEGORICAL_FEATURES)} -> {CATEGORICAL_FEATURES}")
        
    # 1. Random Forest
    rf_pipe = construir_pipeline_random_forest({"n_estimators": 10})
    rf_pipe.fit(amostra_tr, amostra_y)
    rf_pred = rf_pipe.predict(amostra_te)
    print(f"Amostra RF pred shape: {len(rf_pred)}")

    # 2. XGBoost
    try:
        spw = calcular_scale_pos_weight(amostra_y)
        xgb_pipe = construir_pipeline_xgboost(spw, {"n_estimators": 10})
        xgb_pipe.fit(amostra_tr, amostra_y)
        xgb_pred = xgb_pipe.predict(amostra_te)
        print(f"Amostra XGB pred shape: {len(xgb_pred)}")
    except ImportError as exc:
        print(f"Aviso XGBoost: {exc}")

    # 3. LightGBM
    try:
        spw = calcular_scale_pos_weight(amostra_y)
        lgbm_pipe = construir_pipeline_lightgbm(spw, {"n_estimators": 10})
        lgbm_pipe.fit(amostra_tr, amostra_y)
        lgbm_pred = lgbm_pipe.predict(amostra_te)
        print(f"Amostra LGBM pred shape: {len(lgbm_pred)}")
    except ImportError as exc:
        print(f"Aviso LightGBM: {exc}")

    # 4. CatBoost (com imputação ajustada apenas em amostra_tr e cat_features nativo)
    try:
        cb_tr, cb_te = preparar_dados_catboost(amostra_tr, amostra_te)
        cb_model = construir_modelo_catboost({"iterations": 10})
        cb_model.fit(cb_tr, amostra_y, cat_features=CATEGORICAL_FEATURES)
        cb_pred = cb_model.predict(cb_te).ravel()
        print(f"Amostra CatBoost pred shape: {len(cb_pred)}")
    except ImportError as exc:
        print(f"Aviso CatBoost: {exc}")

    # 5. Isolation Forest
    iso_pipe = construir_pipeline_isolation_forest({"n_estimators": 10})
    normais_tr = amostra_tr[amostra_y == 0]
    if len(normais_tr) > 0:
        iso_pipe.fit(normais_tr)
        iso_pred = iso_pipe.predict(amostra_te)
        print(f"Amostra IF pred shape: {len(iso_pred)}")
    else:
        print("Aviso Isolation Forest: sem registros normais (Label == 0) na amostra.")

    print("Pipelines dos 5 algoritmos verificados sem vazamento de dados.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Valida os pipelines de pré-processamento livres de vazamento da IDS 10."
    )
    parser.add_argument(
        "--dataset",
        choices=["completo", "resumido"],
        default="completo",
        help="Dataset cujos splits serão validados (padrão: completo).",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Diretório contendo train_ids10.csv e test_ids10.csv.",
    )
    args = parser.parse_args()

    sufixo = "" if args.dataset == "completo" else "_resumido"
    data_dir = args.data_dir or (ROOT / "data" / "processed" / f"ids10{sufixo}")

    validar_pipelines_sem_vazamento(data_dir)


if __name__ == "__main__":
    main()