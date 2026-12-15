import pytest

from alerts_service.config import Settings
from alerts_service.decision import from_prediction, from_rule
from alerts_service.models import MLPrediction, RuleAlert, ValidationError

FLOW = {
    "src_ip": "10.0.0.1",
    "src_port": 4444,
    "dst_ip": "10.0.0.2",
    "dst_port": 80,
    "protocol": "tcp",
}


def pred(score):
    return MLPrediction.model_validate(
        {"flow": FLOW, "score": score, "model_name": "rf", "model_version": "3"}
    )


def test_score_abaixo_do_limiar_nao_gera_alerta():
    assert from_prediction(pred(0.49), 0.5) is None


@pytest.mark.parametrize("score", [0.5, 0.51, 1.0])
def test_score_no_limiar_ou_acima_gera_alerta_com_origem_fluxo_e_modelo(score):
    d = from_prediction(pred(score), 0.5)
    assert d.source == "ml"
    assert d.flow.dst_port == 80
    assert (d.model_name, d.model_version, d.score) == ("rf", "3", score)


def test_alerta_de_regra_nao_passa_por_limiar():
    d = from_rule(
        RuleAlert.model_validate({"flow": FLOW, "signature": "ET SCAN", "sid": 2001})
    )
    assert (
        d.source == "suricata" and d.model_name is None and d.metadata == {"sid": 2001}
    )


def test_mensagem_invalida_e_rejeitada():
    with pytest.raises(ValidationError):
        MLPrediction.model_validate({"flow": FLOW, "score": 0.9})  # sem modelo
    with pytest.raises(ValidationError):
        RuleAlert.model_validate({"flow": {"src_port": 70000}, "signature": "x"})


def test_limiar_fora_de_0_1_e_recusado():
    with pytest.raises(ValueError):
        Settings.from_env({"ALERT_THRESHOLD": "1.5"})
    assert Settings.from_env({"ALERT_THRESHOLD": "0.8"}).threshold == 0.8
