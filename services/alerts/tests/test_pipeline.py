"""Ponta a ponta: Redis Streams (fakeredis) -> servico -> PostgreSQL real."""

import json

import fakeredis
import psycopg
import pytest

from alerts_service.config import Settings
from alerts_service.consumer import ensure_groups, process_batch, process_pending

S = Settings(threshold=0.7, block_ms=10)
FLOW = {
    "flow_id": "1234567890123456",
    "src_ip": "10.0.0.1",
    "src_port": 4444,
    "dst_ip": "10.0.0.2",
    "dst_port": 80,
    "proto": "TCP",
    "stime": 1797429600.0,
}
SURICATA = {
    "flow_id": "1234567890123456",
    "timestamp": "2026-12-16T14:00:00.123456+0000",
    "src_ip": "10.0.0.1",
    "src_port": 4444,
    "dst_ip": "10.0.0.2",
    "dst_port": 80,
    "proto": "TCP",
    "service": "http",
    "signature_id": 2009582,
    "signature": "ET SCAN Nmap",
    "category": "Attempted Information Leak",
    "severity": 2,
    "action": "allowed",
}


@pytest.fixture
def r():
    r = fakeredis.FakeStrictRedis(decode_responses=True)
    ensure_groups(r, S)
    return r


def put(r, stream, payload):
    r.xadd(
        stream,
        {"payload": payload if isinstance(payload, str) else json.dumps(payload)},
    )


def ml(score, version="3"):
    return {**FLOW, "score": score, "model_name": "rf", "model_version": version}


def rows(conn, sql):
    return conn.execute(sql).fetchall()


def test_criterio_de_aceitacao_alerta_gravado_com_origem_fluxo_e_versao_do_modelo(
    r, conn
):
    put(r, S.ml_stream, ml(0.9))
    put(r, S.rule_stream, SURICATA)
    process_batch(r, conn, S)

    got = rows(
        conn,
        """
        SELECT a.source, a.score, mv.model_name, mv.version, f.dst_port, a.signature
        FROM alerts a JOIN flows f ON f.id = a.flow_id
        LEFT JOIN model_versions mv ON mv.id = a.model_version_id ORDER BY a.source""",
    )
    assert got == [
        ("ml", 0.9, "rf", "3", 80, None),
        ("suricata", None, None, None, 80, "ET SCAN Nmap"),
    ]
    # regra e ML sobre o mesmo fluxo compartilham a mesma linha em flows
    assert rows(conn, "SELECT count(*) FROM flows") == [(1,)]


def test_score_abaixo_do_limiar_nao_gera_alerta_mas_guarda_a_predicao(r, conn):
    put(r, S.ml_stream, ml(0.69))
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM alerts") == [(0,)]
    assert (
        r.xpending(S.ml_stream, S.group)["pending"] == 0
    )  # sem alerta, mas confirmado
    assert rows(conn, "SELECT score, threshold, is_anomaly FROM ml_predictions") == [
        (0.69, 0.7, False)
    ]


def test_score_no_limiar_grava_alerta_e_predicao_anomala_no_mesmo_fluxo(r, conn):
    put(r, S.ml_stream, ml(0.7))
    process_batch(r, conn, S)
    assert rows(
        conn,
        """SELECT p.is_anomaly, p.occurred_at = a.occurred_at FROM ml_predictions p
           JOIN alerts a ON a.flow_id = p.flow_id
            AND a.stream_message_id = p.stream_message_id""",
    ) == [(True, True)]


def test_mensagem_reprocessada_nao_duplica(r, conn):
    put(r, S.ml_stream, ml(0.95))
    process_batch(r, conn, S)
    # simula queda antes do XACK: a mensagem volta a ser entregue
    r.xgroup_setid(S.ml_stream, S.group, "0")
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM alerts") == [(1,)]
    assert rows(conn, "SELECT count(*) FROM ml_predictions") == [(1,)]


def test_mensagem_invalida_vai_para_dead_letter_e_nao_trava_a_fila(r, conn):
    put(r, S.ml_stream, "{nao e json")
    put(r, S.ml_stream, {**FLOW, "score": 0.9})  # sem modelo
    put(r, S.ml_stream, ml(0.99))
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM alerts") == [(1,)]
    assert r.xlen(S.dead_stream) == 2
    assert r.xpending(S.ml_stream, S.group)["pending"] == 0


def test_erro_de_banco_deixa_mensagem_pendente(r, conn):
    put(r, S.ml_stream, ml(0.9))
    conn.execute("ALTER TABLE alerts RENAME TO alerts_x")
    with pytest.raises(psycopg.errors.UndefinedTable):
        process_batch(r, conn, S)
    assert r.xpending(S.ml_stream, S.group)["pending"] == 1  # sera reprocessada
    conn.execute("ALTER TABLE alerts_x RENAME TO alerts")
    assert process_pending(r, conn, S) == 1
    assert rows(conn, "SELECT count(*) FROM alerts") == [(1,)]
    assert r.xpending(S.ml_stream, S.group)["pending"] == 0


def test_nova_versao_do_modelo_gera_nova_linha_em_model_versions(r, conn):
    put(r, S.ml_stream, ml(0.9, "3"))
    put(r, S.ml_stream, ml(0.95, "4"))
    process_batch(r, conn, S)
    assert rows(conn, "SELECT version FROM model_versions ORDER BY version") == [
        ("3",),
        ("4",),
    ]


def test_banco_recusa_alerta_ml_sem_modelo(conn):
    with pytest.raises(psycopg.errors.CheckViolation):
        conn.execute("INSERT INTO alerts (source) VALUES ('ml')")


def test_pendente_de_outro_consumidor_e_recuperada(r, conn):
    put(r, S.ml_stream, ml(0.9))
    r.xreadgroup(
        S.group, "alerts-antigo", {S.ml_stream: ">"}, count=10
    )  # leu e caiu sem XACK
    assert process_pending(r, conn, S) == 1
    assert rows(conn, "SELECT count(*) FROM alerts") == [(1,)]


def test_regra_e_ml_do_mesmo_flow_id_compartilham_o_fluxo_mesmo_sem_5_tupla_igual(
    r, conn
):
    ml_sem_tupla = {
        "flow_id": "1234567890123456",
        "proto": "TCP",
        "score": 0.9,
        "model_name": "rf",
        "model_version": "3",
    }
    put(r, S.rule_stream, SURICATA)
    put(r, S.ml_stream, ml_sem_tupla)
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM flows") == [(1,)]
    assert rows(conn, "SELECT count(DISTINCT flow_id) FROM alerts") == [(1,)]
    # o fluxo guarda a 5-tupla vinda do alerta e o flow_id externo
    assert rows(conn, "SELECT external_flow_id, dst_port FROM flows") == [
        ("1234567890123456", 80)
    ]


def test_flow_ids_diferentes_com_a_mesma_5_tupla_viram_fluxos_diferentes(r, conn):
    put(r, S.rule_stream, SURICATA)
    put(r, S.rule_stream, {**SURICATA, "flow_id": "999"})
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM flows") == [(2,)]
    assert rows(conn, "SELECT count(*) FROM alerts") == [(2,)]


def test_alerta_do_suricata_grava_severidade_categoria_e_horario(r, conn):
    put(r, S.rule_stream, SURICATA)
    process_batch(r, conn, S)
    got = rows(
        conn,
        """SELECT severity, description, metadata->>'sid', metadata->>'action',
                        to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') FROM alerts""",
    )
    assert got == [
        ("2", "Attempted Information Leak", "2009582", "allowed", "2026-12-16 14:00:00")
    ]


def test_mensagem_sem_flow_id_cai_na_5_tupla(r, conn):
    sem_id = {k: v for k, v in SURICATA.items() if k != "flow_id"}
    put(r, S.rule_stream, sem_id)
    put(r, S.rule_stream, sem_id)  # mesma 5-tupla e sem inicio: um unico fluxo
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM flows") == [(1,)]
    assert rows(conn, "SELECT count(*) FROM alerts") == [(2,)]


# --- Correlacao quando a predicao de ML vem sem flow_id (caso real: o capture ainda nao o publica) ---
ML_REAL = {
    "flow_id": "",
    "src_ip": "10.0.0.1",
    "src_port": 4444,
    "dst_ip": "10.0.0.2",
    "dst_port": 80,
    "proto": "TCP",
    "prediction": 1,
    "score": 1.0,
    "model_name": "ids-rf",
    "model_version": "1",
}


def test_payload_real_de_ml_e_gravado(r, conn):
    put(r, S.ml_stream, ML_REAL)
    process_batch(r, conn, S)
    got = rows(
        conn,
        """SELECT a.source, a.score, a.metadata->>'prediction', mv.model_name, mv.version,
                        f.external_flow_id, f.dst_port FROM alerts a
                        JOIN flows f ON f.id = a.flow_id
                        JOIN model_versions mv ON mv.id = a.model_version_id""",
    )
    assert got == [("ml", 1.0, "1", "ids-rf", "1", None, 80)]


def test_ml_sem_flow_id_apos_alerta_de_regra_usa_o_mesmo_fluxo(r, conn):
    put(r, S.rule_stream, SURICATA)
    process_batch(r, conn, S)
    put(r, S.ml_stream, ML_REAL)
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM flows") == [(1,)]
    assert rows(conn, "SELECT count(DISTINCT flow_id) FROM alerts") == [(1,)]


def test_alerta_de_regra_apos_ml_sem_flow_id_adota_o_fluxo_existente(r, conn):
    put(r, S.ml_stream, ML_REAL)
    process_batch(r, conn, S)
    put(r, S.rule_stream, SURICATA)
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM flows") == [(1,)]
    assert rows(conn, "SELECT external_flow_id FROM flows") == [("1234567890123456",)]


def test_5_tupla_diferente_ou_fora_da_janela_nao_liga_os_fluxos(r, conn):
    put(r, S.rule_stream, SURICATA)
    process_batch(r, conn, S)
    put(r, S.ml_stream, {**ML_REAL, "src_port": 9999})  # porta diferente
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM flows") == [(2,)]
    conn.execute("UPDATE flows SET created_at = NOW() - interval '1 hour'")
    put(
        r, S.ml_stream, ML_REAL
    )  # mesma 5-tupla, mas o fluxo e antigo (janela de 10 min)
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM flows") == [(3,)]


def test_mensagem_sem_identificacao_do_fluxo_ainda_e_gravada(r, conn):
    anonimo = {"score": 0.9, "model_name": "rf", "model_version": "3"}
    put(r, S.ml_stream, anonimo)
    put(r, S.ml_stream, anonimo)
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM alerts") == [(2,)]


def test_score_fora_de_0_a_1_vai_para_o_dead_letter(r, conn):
    put(r, S.ml_stream, {**ML_REAL, "score": 7.5})
    process_batch(r, conn, S)
    assert rows(conn, "SELECT count(*) FROM alerts") == [(0,)]
    assert r.xlen(S.dead_stream) == 1
