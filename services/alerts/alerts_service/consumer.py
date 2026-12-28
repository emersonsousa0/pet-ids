"""Consumo dos dois streams (regras e ML) com grupo de consumidores do Redis."""

from __future__ import annotations

import json
import logging
from typing import Any

import psycopg
import redis

from . import decision, repository
from .config import Settings
from .models import MLPrediction, SuricataAlert, ValidationError

log = logging.getLogger("alerts")


def ensure_groups(r: redis.Redis, s: Settings) -> None:
    for stream in (s.rule_stream, s.ml_stream):
        try:
            r.xgroup_create(stream, s.group, id="0", mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise


def handle_message(
    conn: psycopg.Connection[Any],
    s: Settings,
    stream: str,
    message_id: str,
    fields: dict,
) -> str:
    """Processa uma mensagem. Devolve 'saved', 'duplicate', 'below_threshold' ou levanta.

    ValueError/ValidationError = mensagem invalida (vai para o dead-letter, nao trava a fila).
    Erros de banco propagam: a mensagem fica pendente e sera reprocessada.
    """
    payload = json.loads(fields["payload"])
    if stream == s.rule_stream:
        draft = decision.from_rule(SuricataAlert.model_validate(payload))
        alert_id = repository.save_alert(conn, draft, message_id, s.flow_match_window_s)
    elif stream == s.ml_stream:
        pred = MLPrediction.model_validate(payload)
        draft = decision.from_prediction(pred, s.threshold)
        alert_id = repository.save_prediction(
            conn, pred, s.threshold, draft, message_id, s.flow_match_window_s
        )
        if draft is None:
            return "below_threshold"
    else:
        raise ValueError(f"stream desconhecido: {stream}")
    return "saved" if alert_id is not None else "duplicate"


def _process(
    r: redis.Redis, conn: psycopg.Connection[Any], s: Settings, stream: str, messages
) -> int:
    """Grava cada mensagem e so entao a confirma (XACK)."""
    for message_id, fields in messages:
        try:
            result = handle_message(conn, s, stream, message_id, fields or {})
            log.info("%s %s -> %s", stream, message_id, result)
        except (ValueError, KeyError, ValidationError) as exc:
            log.warning("%s %s invalida: %s", stream, message_id, exc)
            payload = (fields or {}).get("payload", "")
            r.xadd(
                s.dead_stream,
                {
                    "stream": stream,
                    "id": message_id,
                    "error": str(exc)[:500],
                    "payload": payload,
                },
            )
        r.xack(stream, s.group, message_id)
    return len(messages)


def process_batch(r: redis.Redis, conn: psycopg.Connection[Any], s: Settings) -> int:
    """Le um lote de mensagens novas de ambos os streams."""
    resp = r.xreadgroup(
        s.group,
        s.consumer,
        {s.rule_stream: ">", s.ml_stream: ">"},
        count=s.batch_size,
        block=s.block_ms,
    )
    return sum(_process(r, conn, s, stream, msgs) for stream, msgs in resp or [])


def process_pending(
    r: redis.Redis, conn: psycopg.Connection[Any], s: Settings, min_idle_ms: int = 0
) -> int:
    """Reprocessa mensagens lidas mas nao confirmadas (queda no meio do processamento).

    XAUTOCLAIM assume tambem as pendentes de outros consumidores do grupo.
    """
    n = 0
    for stream in (s.rule_stream, s.ml_stream):
        while True:
            # Cada mensagem processada recebe XACK e sai da lista de pendentes; por isso
            # reler sempre de "0-0" avanca ate esvaziar (nao depende do cursor devolvido).
            _, msgs, *_ = r.xautoclaim(
                stream,
                s.group,
                s.consumer,
                min_idle_time=min_idle_ms,
                start_id="0-0",
                count=s.batch_size,
            )
            if not msgs:
                break
            n += _process(r, conn, s, stream, msgs)
    return n
