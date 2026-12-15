"""Gravacao no PostgreSQL. Uma transacao por mensagem: fluxo, versao do modelo e alerta."""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from .decision import AlertDraft
from .models import FlowRef

_UPSERT_FLOW = """
INSERT INTO flows (src_ip, src_port, dst_ip, dst_port, protocol, started_at, ended_at)
VALUES (%(src_ip)s, %(src_port)s, %(dst_ip)s, %(dst_port)s, %(protocol)s,
        %(started_at)s, %(ended_at)s)
ON CONFLICT (src_ip, src_port, dst_ip, dst_port, protocol, started_at)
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


def _upsert_flow(cur: psycopg.Cursor[Any], flow: FlowRef) -> int:
    cur.execute(_UPSERT_FLOW, flow.model_dump())
    return cur.fetchone()[0]


def save_alert(
    conn: psycopg.Connection[Any], draft: AlertDraft, message_id: str
) -> int | None:
    """Grava o alerta e devolve o id, ou None se a mensagem ja tinha sido gravada.

    O commit acontece aqui; o chamador so confirma (XACK) a mensagem depois.
    """
    with conn.transaction(), conn.cursor() as cur:
        flow_id = _upsert_flow(cur, draft.flow)
        model_version_id = None
        if draft.model_name is not None:
            cur.execute(
                _UPSERT_MODEL,
                (draft.model_name, draft.model_version, draft.artifact_path),
            )
            model_version_id = cur.fetchone()[0]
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
