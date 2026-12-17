"""Mantem docs/contracts/alerts_contract_v0.yaml e o codigo em sincronia."""

import pathlib

import pytest
import yaml

from alerts_service.config import Settings
from alerts_service.models import MLPrediction, SuricataAlert

CONTRATO = (
    pathlib.Path(__file__).resolve().parents[3]
    / "docs"
    / "contracts"
    / "alerts_contract_v0.yaml"
)


@pytest.fixture(scope="module")
def contrato():
    return yaml.safe_load(CONTRATO.read_text(encoding="utf-8"))


def test_exemplos_do_contrato_sao_aceitos_pelos_modelos(contrato):
    MLPrediction.model_validate(contrato["exemplos"]["ids:ml_predictions"])
    SuricataAlert.model_validate(contrato["exemplos"]["ids:suricata_alerts"])


def test_nomes_dos_streams_e_limiar_padrao_batem_com_o_codigo(contrato):
    s = Settings()
    assert contrato["streams"]["entrada_regras"]["nome"] == s.rule_stream
    assert contrato["streams"]["entrada_ml"]["nome"] == s.ml_stream
    assert contrato["streams"]["saida_mensagens_invalidas"]["nome"] == s.dead_stream
    assert contrato["regras"]["alerta_de_ml"]["limiar"]["padrao"] == s.threshold


def test_campos_obrigatorios_do_contrato_batem_com_os_modelos(contrato):
    for nome, modelo in (
        ("MLPrediction", MLPrediction),
        ("SuricataAlert", SuricataAlert),
    ):
        obrigatorios = {
            c
            for c, d in contrato["schemas"][nome]["campos"].items()
            if d.get("obrigatorio")
        }
        assert obrigatorios == {
            c for c, f in modelo.model_fields.items() if f.is_required()
        }
