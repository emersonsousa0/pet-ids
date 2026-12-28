"""Executa as consultas do dashboard do Grafana (IDS 23) no PostgreSQL real."""

import json
import pathlib
import re

import pytest
from test_pipeline import ML_REAL, SURICATA, S, put, r  # noqa: F401

from alerts_service.consumer import process_batch

DASHBOARD = (
    pathlib.Path(__file__).resolve().parents[2]
    / "grafana"
    / "dashboards"
    / "ids-alertas.json"
)
PAINEIS = {
    p["title"]: p["targets"][0]["rawSql"]
    for p in json.loads(DASHBOARD.read_text(encoding="utf-8"))["panels"]
}


def consulta(conn, titulo):
    """Troca as macros do Grafana por SQL equivalente, sem filtro de periodo."""
    sql = re.sub(r"\$__timeFilter\([\w.]+\)", "TRUE", PAINEIS[titulo])
    sql = re.sub(
        r"\$__timeGroupAlias\(([\w.]+), '1h', 0\)",
        r"date_trunc('hour', \1) AS time",
        sql,
    )
    assert "$__" not in sql, "macro do Grafana sem equivalente no teste"
    return conn.execute(sql).fetchall()


@pytest.fixture
def cenario(r, conn):  # noqa: F811
    """Um fluxo por veredito: ambos, nenhum (2), so regra, so ML e regra sem ML."""

    def predicao(porta, score):
        put(r, S.ml_stream, {**ML_REAL, "src_port": porta, "score": score})

    def regra(porta):
        put(
            r,
            S.rule_stream,
            {**SURICATA, "src_port": porta, "flow_id": str(porta)},
        )

    for porta, score in ((1, 0.9), (2, 0.1), (3, 0.2), (4, 0.3), (5, 0.8)):
        predicao(porta, score)
    for porta in (1, 4, 6):
        regra(porta)
    process_batch(r, conn, S)
    return conn


def test_alertas_por_hora(cenario):
    linhas = consulta(cenario, "Alertas por hora")
    assert {(m, n) for _, m, n in linhas} == {("Regras (Suricata)", 3), ("ML", 2)}


def test_principais_origens(cenario):
    assert consulta(cenario, "Principais origens") == [("10.0.0.1", 3, 2)]


def test_proporcao_normal_e_anomalo(cenario):
    assert consulta(cenario, "Proporção normal × anômalo") == [(3, 2)]


def test_ultimos_alertas(cenario):
    linhas = consulta(cenario, "Últimos alertas")
    assert len(linhas) == 5
    horarios = [linha[0] for linha in linhas]
    assert horarios == sorted(horarios, reverse=True)
    assert {linha[1] for linha in linhas} == {"Regra", "ML"}


def test_concordancia_regras_e_ml(cenario):
    # ambos, nenhum, so regra, so ML, regra sem avaliacao do ML
    assert consulta(cenario, "Concordância regras × ML por fluxo") == [(1, 2, 1, 1, 1)]
    assert consulta(cenario, "Concordância regras × ML") == [(0.6,)]


def test_todas_as_consultas_rodam_com_o_banco_vazio(conn):
    for titulo in PAINEIS:
        consulta(conn, titulo)
