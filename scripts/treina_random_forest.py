import hashlib
import json
from pathlib import Path

import joblib
import mlflow
import mlflow.sklearn
import pandas as pd
from mlflow.models import infer_signature
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

ROOT = Path(__file__).resolve().parents[1]

DATASET_PATH = ROOT / "Dataset_resumido.csv"
MODEL_DIR = ROOT / "models"
METRICS_DIR = ROOT / "docs" / "metrics"

MLFLOW_DB_PATH = ROOT / "mlflow.db"
MLFLOW_ARTIFACT_DIR = ROOT / "mlartifacts"

EXPERIMENT_NAME = "PET-IDS-RandomForest"
REGISTERED_MODEL_NAME = "PET-IDS-RandomForest"
RUN_NAME = "baseline_random_forest"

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

CATEGORICAL_FEATURES = ["proto", "state"]
ALL_FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES

TARGET = "Label"

RANDOM_STATE = 42
TEST_SIZE = 0.20

N_ESTIMATORS = 200
CLASS_WEIGHT = "balanced"
N_JOBS = -1

CLASS_NAMES = {
    0: "benigno",
    1: "ataque",
}


def calculate_sha256(file_path):
    """Calcula o hash SHA-256 do arquivo original."""
    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def configure_mlflow():
    """Configura o Tracking e o armazenamento local de artefatos."""
    MLFLOW_ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)

    tracking_uri = (
        f"sqlite:///{MLFLOW_DB_PATH.resolve().as_posix()}"
    )

    mlflow.set_tracking_uri(tracking_uri)

    # Cria o experimento somente se ele ainda não existir.
    experiment = mlflow.get_experiment_by_name(EXPERIMENT_NAME)

    if experiment is None:
        mlflow.create_experiment(
            name=EXPERIMENT_NAME,
            artifact_location=MLFLOW_ARTIFACT_DIR.resolve().as_uri(),
        )

    mlflow.set_experiment(EXPERIMENT_NAME)


def main():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset não encontrado: {DATASET_PATH}"
        )

    dataset_hash = calculate_sha256(DATASET_PATH)

    configure_mlflow()

    print("Carregando dataset...")
    df = pd.read_csv(DATASET_PATH, low_memory=False)

    required_columns = ALL_FEATURES + [TARGET]
    missing_columns = [
        column for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Colunas obrigatórias ausentes: {missing_columns}"
        )

    # Recorte B: registros com duração preenchida.
    df = df.loc[df["dur"].notna()].copy()

    # Conversão explícita do alvo.
    df[TARGET] = pd.to_numeric(
        df[TARGET], errors="raise"
    ).astype(int)

    if set(df[TARGET].unique()) != {0, 1}:
        raise ValueError(
            "O alvo precisa conter exatamente as classes 0 e 1."
        )

    X = df[ALL_FEATURES]
    y = df[TARGET]

    print(f"Registros selecionados: {len(df)}")
    print("\nDistribuição das classes:")
    print(y.value_counts().sort_index())

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    numeric_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
        ]
    )

    categorical_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            (
                "onehot",
                OneHotEncoder(handle_unknown="ignore"),
            ),
        ]
    )

    preprocessing = ColumnTransformer(
        transformers=[
            ("numeric", numeric_pipeline, NUMERIC_FEATURES),
            (
                "categorical",
                categorical_pipeline,
                CATEGORICAL_FEATURES,
            ),
        ]
    )

    pipeline = Pipeline(
        steps=[
            ("preprocessing", preprocessing),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=N_ESTIMATORS,
                    class_weight=CLASS_WEIGHT,
                    random_state=RANDOM_STATE,
                    n_jobs=N_JOBS,
                ),
            ),
        ]
    )

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    METRICS_DIR.mkdir(parents=True, exist_ok=True)

    model_path = MODEL_DIR / "random_forest_baseline.joblib"
    metrics_path = (
        METRICS_DIR / "random_forest_baseline.json"
    )

    with mlflow.start_run(run_name=RUN_NAME):
        mlflow.set_tags(
            {
                "model_role": "baseline",
                "model_status": "baseline_pending_approval",
                "task": "IDS-11",
                "dataset": DATASET_PATH.name,
            }
        )

        print("\nTreinando Random Forest...")
        pipeline.fit(X_train, y_train)

        predictions = pipeline.predict(X_test)
        probabilities = pipeline.predict_proba(X_test)

        classifier = pipeline.named_steps["classifier"]
        classes = classifier.classes_

        precision, recall, f1, support = (
            precision_recall_fscore_support(
                y_test,
                predictions,
                labels=[0, 1],
                zero_division=0,
            )
        )

        class_metrics = {}
        mlflow_metrics = {}

        for index, label in enumerate([0, 1]):
            probability_index = list(classes).index(label)

            pr_auc = average_precision_score(
                (y_test == label).astype(int),
                probabilities[:, probability_index],
            )

            values = {
                "nome": CLASS_NAMES[label],
                "precision": float(precision[index]),
                "recall": float(recall[index]),
                "f1_score": float(f1[index]),
                "pr_auc": float(pr_auc),
                "support": int(support[index]),
            }

            class_metrics[str(label)] = values

            for metric_name in (
                "precision",
                "recall",
                "f1_score",
                "pr_auc",
            ):
                mlflow_metrics[
                    f"{metric_name}_class_{label}"
                ] = values[metric_name]

            mlflow_metrics[
                f"support_class_{label}"
            ] = float(values["support"])

        cm = confusion_matrix(
            y_test,
            predictions,
            labels=[0, 1],
        )

        confusion = {
            "ordem_classes": ["benigno (0)", "ataque (1)"],
            "valores": cm.tolist(),
            "verdadeiros_negativos": int(cm[0, 0]),
            "falsos_positivos": int(cm[0, 1]),
            "falsos_negativos": int(cm[1, 0]),
            "verdadeiros_positivos": int(cm[1, 1]),
        }

        accuracy = float(
            accuracy_score(y_test, predictions)
        )

        metrics = {
            "experimento": "baseline_random_forest",
            "dataset": DATASET_PATH.name,
            "dataset_sha256": dataset_hash,
            "recorte": "registros com dur preenchida",
            "total_registros": len(df),
            "registros_treino": len(X_train),
            "registros_teste": len(X_test),
            "proporcao_teste": TEST_SIZE,
            "random_state": RANDOM_STATE,
            "modelo": "RandomForestClassifier",
            "status_modelo": "baseline_pending_approval",
            "parametros": {
                "n_estimators": N_ESTIMATORS,
                "class_weight": CLASS_WEIGHT,
                "random_state": RANDOM_STATE,
                "n_jobs": N_JOBS,
            },
            "variaveis_numericas": NUMERIC_FEATURES,
            "variaveis_categoricas": CATEGORICAL_FEATURES,
            "variaveis_excluidas": {
                "service": (
                    "Excluída do primeiro baseline devido à alta "
                    "proporção de ausências e forte associação entre "
                    "ausência e classe. Será candidata a comparação."
                ),
                "ct_state_ttl": "Pendente de decisão no contrato.",
                "trans_depth": "Totalmente ausente no recorte.",
                "res_bdy_len": "Totalmente ausente no recorte.",
                "is_sm_ips_ports": "Constante no recorte.",
            },
            "matriz_confusao": confusion,
            "accuracy": accuracy,
            "metricas_por_classe": class_metrics,
        }

        # Preserva os arquivos locais da IDS 8.
        joblib.dump(pipeline, model_path)

        with metrics_path.open(
            "w", encoding="utf-8"
        ) as file:
            json.dump(
                metrics,
                file,
                ensure_ascii=False,
                indent=4,
            )

        # Registra os hiperparâmetros e metadados.
        mlflow.log_params(
            {
                "modelo": "RandomForestClassifier",
                "n_estimators": N_ESTIMATORS,
                "class_weight": CLASS_WEIGHT,
                "random_state": RANDOM_STATE,
                "n_jobs": N_JOBS,
                "test_size": TEST_SIZE,
                "dataset": DATASET_PATH.name,
                "dataset_sha256": dataset_hash,
                "total_registros": len(df),
                "registros_treino": len(X_train),
                "registros_teste": len(X_test),
            }
        )

        # Registra as métricas gerais e por classe.
        mlflow_metrics["accuracy"] = accuracy
        mlflow.log_metrics(mlflow_metrics)

        # Registra a lista de features e informações do dataset.
        mlflow.log_dict(
            {
                "features_numericas": NUMERIC_FEATURES,
                "features_categoricas": CATEGORICAL_FEATURES,
                "features_utilizadas": ALL_FEATURES,
                "variavel_alvo": TARGET,
            },
            "metadata/features.json",
        )

        mlflow.log_dict(
            {
                "dataset": DATASET_PATH.name,
                "sha256": dataset_hash,
                "recorte": "registros com dur preenchida",
                "total_registros": len(df),
            },
            "metadata/dataset.json",
        )

        mlflow.log_dict(
            confusion,
            "metrics/matriz_confusao.json",
        )

        # Preserva também os arquivos locais como artefatos da execução.
        mlflow.log_artifact(
            str(metrics_path),
            artifact_path="metrics",
        )

        mlflow.log_artifact(
            str(model_path),
            artifact_path="models/joblib",
        )

        # Gera assinatura do modelo para facilitar sua reutilização.
        input_example = X_train.head(5)
        predictions_example = pipeline.predict(input_example)
        signature = infer_signature(
            input_example,
            predictions_example,
        )

        # Registra o Pipeline e cria uma versão no Model Registry.
        print("\nRegistrando modelo no MLflow Model Registry...")

        mlflow.sklearn.log_model(
            sk_model=pipeline,
            name="random_forest_baseline",
            registered_model_name=REGISTERED_MODEL_NAME,
            signature=signature,
            input_example=input_example,
            await_registration_for=300,
            skops_trusted_types=[
                "numpy.dtype",
                "sklearn.tree._tree.Tree",
            ],
            tags={
                "model_role": "baseline",
                "model_status": "baseline_pending_approval",
            },
        )

        print("\n===== RESULTADOS DO BASELINE =====")
        print(f"Acurácia: {accuracy:.4f}")

        for label, values in class_metrics.items():
            print(f"\nClasse {label} - {values['nome']}")
            print(f"Precision: {values['precision']:.4f}")
            print(f"Recall:    {values['recall']:.4f}")
            print(f"F1-score:  {values['f1_score']:.4f}")
            print(f"PR-AUC:    {values['pr_auc']:.4f}")
            print(f"Support:   {values['support']}")

        print("\nHash SHA-256 do dataset:")
        print(dataset_hash)

        print("\nArquivos locais salvos:")
        print(model_path)
        print(metrics_path)

        print("\nExperimento MLflow:")
        print(EXPERIMENT_NAME)

        print("\nModelo registrado:")
        print(REGISTERED_MODEL_NAME)


if __name__ == "__main__":
    main()
