import json

import pytest

from alerts_service.config import Settings
from alerts_service.decision import from_prediction, from_rule
from alerts_service.models import FlowRef, MLPrediction, SuricataAlert, ValidationError

# Exemplo do contrato redis_streams_v1 (ids:suricata_alerts)
SURICATA = json.loads(
    """{"flow_id": "1234567890123456", "timestamp": "2026-12-16T14:00:00.123456+0000",
    "src_ip": "192.168.56.101", "src_port": 54321, "dst_ip": "192.168.56.102", "dst_port": 80,
    "proto": "TCP", "service": "http", "signature_id": 2001219,
    "signature": "ET SCAN Potential SSH Scan", "category": "Attempted Information Leak",
    "severity": 2, "action": "allowed"}"""
)
FLOW = {
    "flow_id": "1234567890123456",
    "src_ip": "192.168.56.101",
    "src_port": 54321,
    "dst_ip": "192.168.56.102",
    "dst_port": 80,
    "proto": "TCP",
}


def pred(score):
    return MLPrediction.model_validate(
        {**FLOW, "score": score, "model_name": "rf", "model_version": "3"}
    )


def test_score_abaixo_do_limiar_nao_gera_alerta():
    assert from_prediction(pred(0.49), 0.5) is None


@pytest.mark.parametrize("score", [0.5, 0.51, 1.0])
def test_score_no_limiar_ou_acima_gera_alerta_com_origem_fluxo_e_modelo(score):
    d = from_prediction(pred(score), 0.5)
    assert d.source == "ml"
    assert (d.flow.flow_id, d.flow.dst_port) == ("1234567890123456", 80)
    assert (d.model_name, d.model_version, d.score) == ("rf", "3", score)


def test_alerta_do_suricata_nao_passa_por_limiar_e_mapeia_os_campos():
    d = from_rule(SuricataAlert.model_validate(SURICATA))
    assert d.source == "suricata" and d.model_name is None
    assert d.signature == "ET SCAN Potential SSH Scan"
    assert d.severity == "2" and d.description == "Attempted Information Leak"
    assert d.metadata == {
        "sid": 2001219,
        "category": "Attempted Information Leak",
        "action": "allowed",
        "service": "http",
    }
    assert d.flow.flow_id == "1234567890123456" and d.flow.protocol == "TCP"
    assert d.occurred_at.isoformat() == "2026-12-16T14:00:00.123456+00:00"


def test_flow_id_numerico_vira_texto():
    assert SuricataAlert.model_validate(
        {**SURICATA, "flow_id": 1234567890123456}
    ).flow_id == ("1234567890123456")


def test_flowref_aceita_os_nomes_do_ids_flows():
    f = FlowRef.model_validate(
        {
            "flow_id": "9",
            "proto": "UDP",
            "stime": 1797429600.5,
            "ltime": "1797429601.5",
            "src_port": "",
        }
    )
    assert f.protocol == "UDP" and f.src_port is None
    assert f.started_at.isoformat() == "2026-12-16T14:00:00.500000+00:00"
    assert f.ended_at.isoformat() == "2026-12-16T14:00:01.500000+00:00"


def test_mensagem_invalida_e_rejeitada():
    with pytest.raises(ValidationError):
        MLPrediction.model_validate({**FLOW, "score": 0.9})  # sem modelo
    with pytest.raises(ValidationError):
        SuricataAlert.model_validate({**SURICATA, "src_port": 70000})
    with pytest.raises(ValidationError):
        SuricataAlert.model_validate(
            {k: v for k, v in SURICATA.items() if k != "signature"}
        )


def test_limiar_fora_de_0_1_e_recusado():
    with pytest.raises(ValueError):
        Settings.from_env({"ALERT_THRESHOLD": "1.5"})
    assert Settings.from_env({"ALERT_THRESHOLD": "0.8"}).threshold == 0.8


def test_payload_de_ml_do_contrato_com_flow_id_vazio():
    m = MLPrediction.model_validate(
        {
            "flow_id": "",
            "src_ip": "192.168.56.101",
            "src_port": 54321,
            "dst_ip": "192.168.56.102",
            "dst_port": 80,
            "proto": "TCP",
            "prediction": 1,
            "score": 1.0,
            "model_name": "ids-rf",
            "model_version": "1",
        }
    )
    d = from_prediction(m, 0.5)
    assert d.flow.flow_id is None and d.flow.protocol == "TCP"
    assert (d.model_name, d.model_version, d.score) == ("ids-rf", "1", 1.0)
    assert d.metadata["prediction"] == 1


@pytest.mark.parametrize("score", [-0.1, 1.5])
def test_score_fora_de_0_a_1_e_mensagem_invalida(score):
    with pytest.raises(ValidationError):
        MLPrediction.model_validate(
            {**FLOW, "score": score, "model_name": "rf", "model_version": "3"}
        )
