"""Consumidor Redis Streams + validacao Pydantic + inferencia MLflow (IDS 17)."""

from __future__ import annotations

import argparse
import json
import logging
import os
from typing import Any, Protocol

from pydantic import ValidationError

from services.inference.schema import (
    ClassificationResult,
    FlowRecord,
    parse_stream_fields,
)

logger = logging.getLogger("ids.inference")

FLOWS_STREAM = os.getenv("REDIS_FLOWS_STREAM", "ids:flows")
PREDICTIONS_STREAM = os.getenv("REDIS_PREDICTIONS_STREAM", "ids:ml_predictions")
INVALID_STREAM = os.getenv("REDIS_INVALID_STREAM", "ids:invalid_flows")
CONSUMER_GROUP = os.getenv("REDIS_CONSUMER_GROUP", "inference-group")
CONSUMER_NAME = os.getenv("REDIS_CONSUMER_NAME", "inference-1")


class ModelProtocol(Protocol):
    """Interface minima para modelo carregado do MLflow."""

    def predict(self, data: Any) -> Any: ...


class RedisStreamProtocol(Protocol):
    """Interface minima do cliente Redis para consumo e publicacao."""

    def xgroup_create(self, name: str, groupname: str, id: str = "0", mkstream: bool = False) -> Any: ...
    def xreadgroup(
        self,
        groupname: str,
        consumername: str,
        streams: dict[str, str],
        count: int | None = None,
        block: int | None = None,
    ) -> Any: ...
    def xack(self, name: str, groupname: str, *ids: str) -> Any: ...
    def xadd(self, name: str, fields: dict[str, str]) -> Any: ...


def load_model_from_mlflow(model_uri: str, tracking_uri: str | None = None) -> ModelProtocol:
    """Carrega o modelo aprovado do MLflow."""
    import mlflow

    if tracking_uri:
        mlflow.set_tracking_uri(tracking_uri)
    return mlflow.pyfunc.load_model(model_uri)


def resolve_model_version(model: Any, fallback: str) -> str:
    """Extrai a versao/run_id do modelo MLflow quando disponivel."""
    metadata = getattr(model, "metadata", None)
    if metadata is not None:
        for attr in ("model_version", "version", "run_id"):
            val = getattr(metadata, attr, None)
            if val:
                return str(val)
    return fallback


def _extract_prediction_and_score(model: Any, features: dict[str, Any]) -> tuple[int, float]:
    """Executa inferencia e extrai (classe, probabilidade de ataque)."""
    proba_fn = getattr(model, "predict_proba", None)
    if proba_fn is None:
        sklearn_model = getattr(getattr(model, "_model_impl", None), "sklearn_model", None)
        proba_fn = getattr(sklearn_model, "predict_proba", None)

    if callable(proba_fn):
        probas = proba_fn([features])[0]
        score = float(probas[1]) if len(probas) > 1 else float(probas[0])
        prediction = int(score >= 0.5)
        return prediction, score

    preds = model.predict([features])
    raw_pred = preds[0]
    if isinstance(raw_pred, (list, tuple)):
        prediction = int(raw_pred[0])
        score = float(raw_pred[1]) if len(raw_pred) > 1 else float(prediction)
        return prediction, score

    prediction = int(raw_pred)
    return prediction, float(raw_pred)


class InferenceWorker:
    """Consome fluxos do Redis Streams, valida com Pydantic e classifica com MLflow."""

    def __init__(
        self,
        client: RedisStreamProtocol,
        model: ModelProtocol,
        model_name: str = "ids-model",
        model_version: str = "1",
        flows_stream: str = FLOWS_STREAM,
        predictions_stream: str = PREDICTIONS_STREAM,
        invalid_stream: str = INVALID_STREAM,
        group_name: str = CONSUMER_GROUP,
        consumer_name: str = CONSUMER_NAME,
    ) -> None:
        self.client = client
        self.model = model
        self.model_name = model_name
        self.model_version = model_version
        self.flows_stream = flows_stream
        self.predictions_stream = predictions_stream
        self.invalid_stream = invalid_stream
        self.group_name = group_name
        self.consumer_name = consumer_name

    def ensure_group(self) -> None:
        """Garante a existencia do consumer group no Redis."""
        try:
            self.client.xgroup_create(self.flows_stream, self.group_name, id="0", mkstream=True)
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def process_message(self, message_id: str, fields: dict[str, Any]) -> ClassificationResult | None:
        """Valida um fluxo, executa inferencia e publica o resultado (ou rejeita se invalido)."""
        try:
            raw = parse_stream_fields(fields)
            flow = FlowRecord.model_validate(raw)
        except (ValueError, ValidationError) as exc:
            logger.warning("Fluxo invalido rejeitado (id=%s): %s", message_id, exc)
            self.client.xadd(
                self.invalid_stream,
                {
                    "payload": json.dumps(
                        {
                            "message_id": message_id,
                            "error": str(exc),
                            "raw_fields": fields,
                        }
                    )
                },
            )
            self.client.xack(self.flows_stream, self.group_name, message_id)
            return None

        prediction, score = _extract_prediction_and_score(self.model, flow.to_feature_dict())

        result = ClassificationResult(
            flow_id=flow.flow_id,
            src_ip=flow.src_ip,
            src_port=flow.src_port,
            dst_ip=flow.dst_ip,
            dst_port=flow.dst_port,
            proto=flow.proto,
            prediction=prediction,
            score=score,
            model_name=self.model_name,
            model_version=self.model_version,
        )
        self.client.xadd(self.predictions_stream, {"payload": result.model_dump_json()})
        self.client.xack(self.flows_stream, self.group_name, message_id)
        return result

    def reclaim_pending(self, min_idle_ms: int = 60_000, count: int = 50) -> dict[str, int]:
        """Recupera mensagens pendentes de consumidores inativos via XAUTOCLAIM."""
        stats = {"classified": 0, "rejected": 0}
        xautoclaim = getattr(self.client, "xautoclaim", None)
        if not callable(xautoclaim):
            return stats
        res = xautoclaim(
            self.flows_stream,
            self.group_name,
            self.consumer_name,
            min_idle_ms,
            start_id="0-0",
            count=count,
        )
        messages = res[1] if isinstance(res, (list, tuple)) and len(res) > 1 else []
        for message_id, fields in messages:
            result = self.process_message(message_id, fields)
            if result is None:
                stats["rejected"] += 1
            else:
                stats["classified"] += 1
        return stats

    def run_once(self, count: int = 50, block_ms: int = 1000) -> dict[str, int]:
        """Le um lote de mensagens do stream e processa cada uma."""
        stats = self.reclaim_pending(count=count)
        entries = self.client.xreadgroup(
            self.group_name,
            self.consumer_name,
            {self.flows_stream: ">"},
            count=count,
            block=block_ms,
        )
        if not entries:
            return stats

        for _stream_name, messages in entries:
            for message_id, fields in messages:
                result = self.process_message(message_id, fields)
                if result is None:
                    stats["rejected"] += 1
                else:
                    stats["classified"] += 1
        return stats


def main() -> None:
    import redis

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(description="Servico de inferencia PET-IDS (IDS 17).")
    parser.add_argument("--redis-url", default=os.getenv("REDIS_URL", "redis://redis:6379/0"))
    parser.add_argument("--model-uri", default=os.getenv("MLFLOW_MODEL_URI", "models:/ids-rf/Production"))
    parser.add_argument("--tracking-uri", default=os.getenv("MLFLOW_TRACKING_URI"))
    parser.add_argument("--model-name", default=os.getenv("MODEL_NAME", "ids-rf"))
    parser.add_argument("--model-version", default=os.getenv("MODEL_VERSION", "1"))
    args = parser.parse_args()

    client = redis.Redis.from_url(args.redis_url, decode_responses=True)
    model = load_model_from_mlflow(args.model_uri, tracking_uri=args.tracking_uri)
    model_version = resolve_model_version(model, args.model_version)
    worker = InferenceWorker(
        client=client,
        model=model,
        model_name=args.model_name,
        model_version=model_version,
    )
    worker.ensure_group()
    while True:
        worker.run_once()


if __name__ == "__main__":
    main()
