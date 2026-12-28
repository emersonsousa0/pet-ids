"""Gravacao no PostgreSQL. Uma transacao por mensagem: fluxo, versao do modelo e alerta."""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from .decision import AlertDraft
from .models import FlowRef, MLPrediction

_FLOW_COLS = "(src_ip, src_port, dst_ip, dst_port, protocol, started_at, ended_at)"
_FLOW_VALS = (
    "(%(src_ip)s, %(src_port)s, %(dst_ip)s, %(dst_port)s, %(protocol)s, "
    "%(started_at)s, %(ended_at)s)"
)

# Com flow_id (Suricata): o fluxo e unico por ele; campos ja conhecidos nao sao sobrescritos por NULL.
_UPSERT_FLOW_BY_ID = f"""
INSERT INTO flows (external_flow_id, {_FLOW_COLS[1:]}
VALUES (%(flow_id)s, {_FLOW_VALS[1:]}
ON CONFLICT (external_flow_id) WHERE external_flow_id IS NOT NULL
DO UPDATE SET
    src_ip     = COALESCE(flows.src_ip, EXCLUDED.src_ip),
    src_port   = COALESCE(flows.src_port, EXCLUDED.src_port),
    dst_ip     = COALESCE(flows.dst_ip, EXCLUDED.dst_ip),
    dst_port   = COALESCE(flows.dst_port, EXCLUDED.dst_port),
    protocol   = COALESCE(flows.protocol, EXCLUDED.protocol),
    started_at = COALESCE(flows.started_at, EXCLUDED.started_at),
    ended_at   = COALESCE(EXCLUDED.ended_at, flows.ended_at)
RETURNING id
"""

# Sem flow_id: 5-tupla + inicio.
_UPSERT_FLOW_BY_TUPLE = f"""
INSERT INTO flows {_FLOW_COLS}
VALUES {_FLOW_VALS}
ON CONFLICT (src_ip, src_port, dst_ip, dst_port, protocol, started_at)
WHERE external_flow_id IS NULL
DO UPDATE SET ended_at = COALESCE(EXCLUDED.ended_at, flows.ended_at)
RETURNING id
"""

_UPSERT_MODEL = """
INSERT INTO model_versions (model_name, version, artifact_path)
VALUES (%s, %s, %s)
ON CONFLICT (model_name, version)
DO UPDATE SET artifact_path = COALESCE(model_versions.artifact_path, EXCLUDED.artifact_path)
RETURNING id
"""

_INSERT_ALERT = """
INSERT INTO alerts (flow_id, source, signature, description, severity, occurred_at,
                    metadata, score, model_version_id, stream_message_id)
VALUES (%s, %s, %s, %s, %s, COALESCE(%s, NOW()), %s, %s, %s, %s)
ON CONFLICT (source, stream_message_id) WHERE stream_message_id IS NOT NULL
DO NOTHING
RETURNING id
"""

_INSERT_PREDICTION = """
INSERT INTO ml_predictions (flow_id, model_version_id, score, threshold, occurred_at,
                            stream_message_id)
VALUES (%s, %s, %s, %s, COALESCE(%s, NOW()), %s)
ON CONFLICT (stream_message_id) DO NOTHING
"""


_TUPLE_MATCH = """
    src_ip = %(src_ip)s AND src_port = %(src_port)s
    AND dst_ip = %(dst_ip)s AND dst_port = %(dst_port)s
    AND protocol IS NOT DISTINCT FROM %(protocol)s
    AND created_at >= NOW() - make_interval(secs => %(window)s)
"""

# Mensagem COM flow_id cujo fluxo ainda nao existe: adota uma linha "orfa" (criada sem flow_id,
# ex. por uma predicao de ML) com a mesma 5-tupla na janela, em vez de duplicar o fluxo.
_ADOPT_ORPHAN = f"""
UPDATE flows SET external_flow_id = %(flow_id)s
WHERE id = (
    SELECT id FROM flows
    WHERE external_flow_id IS NULL AND {_TUPLE_MATCH}
    ORDER BY created_at DESC LIMIT 1
)
AND NOT EXISTS (SELECT 1 FROM flows WHERE external_flow_id = %(flow_id)s)
RETURNING id
"""

# Mensagem SEM flow_id: reaproveita o fluxo mais recente com a mesma 5-tupla na janela.
_FIND_BY_TUPLE = f"""
UPDATE flows SET
    started_at = COALESCE(started_at, %(started_at)s),
    ended_at   = COALESCE(%(ended_at)s, ended_at)
WHERE id = (
    SELECT id FROM flows WHERE {_TUPLE_MATCH}
    ORDER BY created_at DESC LIMIT 1
)
RETURNING id
"""


def _has_tuple(flow: FlowRef) -> bool:
    return None not in (flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port)


def _upsert_flow(cur: psycopg.Cursor[Any], flow: FlowRef, window_s: int) -> int:
    """Resolve a linha de flows. Prioridade: flow_id > 5-tupla recente > novo fluxo."""
    params = {**flow.model_dump(), "window": window_s}
    if flow.flow_id:
        if _has_tuple(flow):
            cur.execute(_ADOPT_ORPHAN, params)
            row = cur.fetchone()
            if row:
                return row[0]
        cur.execute(_UPSERT_FLOW_BY_ID, params)
        return cur.fetchone()[0]
    if _has_tuple(flow):
        cur.execute(_FIND_BY_TUPLE, params)
        row = cur.fetchone()
        if row:
            return row[0]
    cur.execute(_UPSERT_FLOW_BY_TUPLE, params)
    return cur.fetchone()[0]


def _upsert_model(
    cur: psycopg.Cursor[Any], name: str, version: str, artifact_path: str | None
) -> int:
    cur.execute(_UPSERT_MODEL, (name, version, artifact_path))
    return cur.fetchone()[0]


def _insert_alert(
    cur: psycopg.Cursor[Any],
    draft: AlertDraft,
    message_id: str,
    flow_id: int,
    model_version_id: int | None,
) -> int | None:
    cur.execute(
        _INSERT_ALERT,
        (
            flow_id,
            draft.source,
            draft.signature,
            draft.description,
            draft.severity,
            draft.occurred_at,
            Jsonb(draft.metadata),
            draft.score,
            model_version_id,
            message_id,
        ),
    )
    row = cur.fetchone()
    return row[0] if row else None


def save_alert(
    conn: psycopg.Connection[Any],
    draft: AlertDraft,
    message_id: str,
    match_window_s: int = 600,
) -> int | None:
    """Grava o alerta e devolve o id, ou None se a mensagem ja tinha sido gravada.

    O commit acontece aqui; o chamador so confirma (XACK) a mensagem depois.
    """
    with conn.transaction(), conn.cursor() as cur:
        flow_id = _upsert_flow(cur, draft.flow, match_window_s)
        model_version_id = None
        if draft.model_name is not None:
            model_version_id = _upsert_model(
                cur, draft.model_name, draft.model_version, draft.artifact_path
            )
        return _insert_alert(cur, draft, message_id, flow_id, model_version_id)


def save_prediction(
    conn: psycopg.Connection[Any],
    pred: MLPrediction,
    threshold: float,
    draft: AlertDraft | None,
    message_id: str,
    match_window_s: int = 600,
) -> int | None:
    """Grava a predicao (normal ou anomala) e, na mesma transacao, o alerta se houver.

    Devolve o id do alerta, ou None se nao ha alerta ou a mensagem ja tinha sido gravada.
    """
    with conn.transaction(), conn.cursor() as cur:
        flow_id = _upsert_flow(cur, pred.flow(), match_window_s)
        model_version_id = _upsert_model(
            cur, pred.model_name, pred.model_version, pred.artifact_path
        )
        cur.execute(
            _INSERT_PREDICTION,
            (
                flow_id,
                model_version_id,
                pred.score,
                threshold,
                pred.started_at,
                message_id,
            ),
        )
        if draft is None:
            return None
        return _insert_alert(cur, draft, message_id, flow_id, model_version_id)
