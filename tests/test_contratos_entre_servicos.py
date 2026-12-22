"""Contratos entre os servicos: a saida de um precisa ser aceita pelo proximo.

capture --(ids:flows)--> inference --(ids:ml_predictions)--> alerts
suricata publisher --(ids:suricata_alerts)--> alerts

Cada servico tem testes proprios com dados por quem o escreveu. Aqui os
dados saem do codigo real do servico anterior, entao uma mudanca de formato de um
lado quebra o teste antes de quebrar o pipeline. Precisam do pydantic.
"""

import importlib
import json
import unittest

from _carregar import garantir_redis, tem_modulo

garantir_redis()
TEM_PYDANTIC = tem_modulo("pydantic")
MOTIVO = "instale o pydantic (services/alerts/requirements-dev.txt)"
if TEM_PYDANTIC:
    captura = importlib.import_module("services.capture.capture_stream")
    inferencia = importlib.import_module("services.inference.schema")
    publicador = importlib.import_module("services.suricata.publisher")
    modelos = importlib.import_module("services.alerts.alerts_service.models")
    decisao = importlib.import_module("services.alerts.alerts_service.decision")


def evento(tipo, proto="TCP", porta_origem=40000, porta_destino=80, **extra):
    base = {
        "timestamp": "2025-08-20T16:00:02.000000+0000",
        "event_type": tipo,
        "flow_id": 1234567890123456,
        "src_ip": "192.168.56.102",
        "dest_ip": "192.168.56.101",
        "proto": proto,
    }
    if proto != "ICMP":
        base.update(src_port=porta_origem, dest_port=porta_destino)
    base.update(extra)
    return base


def evento_flow(**opcoes):
    return evento(
        "flow",
        flow={
            "pkts_toserver": 10,
            "pkts_toclient": 5,
            "bytes_toserver": 1000,
            "bytes_toclient": 500,
            "start": "2025-08-20T16:00:00.000000+0000",
            "end": "2025-08-20T16:00:02.000000+0000",
            "state": "closed",
        },
        **opcoes,
    )


def evento_alert(**opcoes):
    return evento(
        "alert",
        alert={
            "action": "allowed",
            "signature_id": 2009582,
            "signature": "ET SCAN Nmap",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
        **opcoes,
    )


def mensagem_de_ml(evento_do_fluxo, score=0.93):
    """capture -> inference: o que o alerts recebe em ids:ml_predictions."""
    campos = {k: str(v) for k, v in captura.build_row(evento_do_fluxo).items()}
    fluxo = inferencia.FlowRecord.model_validate(campos)
    resultado = inferencia.ClassificationResult(
        flow_id=fluxo.flow_id,
        src_ip=fluxo.src_ip,
        src_port=fluxo.src_port,
        dst_ip=fluxo.dst_ip,
        dst_port=fluxo.dst_port,
        proto=fluxo.proto,
        prediction=int(score >= 0.5),
        score=score,
        model_name="rf",
        model_version="3",
    )
    return json.loads(resultado.model_dump_json())


def cinco_tupla(fluxo):
    return (
        fluxo.src_ip,
        fluxo.src_port,
        fluxo.dst_ip,
        fluxo.dst_port,
        fluxo.protocol,
    )


@unittest.skipUnless(TEM_PYDANTIC, MOTIVO)
class TestCaptureParaInference(unittest.TestCase):
    def test_toda_linha_do_capture_e_aceita_pela_validacao(self):
        for proto in ("TCP", "UDP", "ICMP"):
            with self.subTest(proto=proto):
                campos = {
                    k: str(v)
                    for k, v in captura.build_row(evento_flow(proto=proto)).items()
                }
                fluxo = inferencia.FlowRecord.model_validate(campos)
                self.assertEqual(fluxo.proto, proto)

    def test_colunas_do_capture_cobrem_as_obrigatorias_do_schema(self):
        obrigatorias = {
            nome
            for nome, campo in inferencia.FlowRecord.model_fields.items()
            if campo.is_required()
        }
        self.assertLessEqual(obrigatorias, set(captura.FIELDNAMES))


@unittest.skipUnless(TEM_PYDANTIC, MOTIVO)
class TestInferenceParaAlerts(unittest.TestCase):
    def test_predicao_e_aceita_pelo_modelo_do_alerts(self):
        predicao = modelos.MLPrediction.model_validate(mensagem_de_ml(evento_flow()))
        self.assertEqual(predicao.score, 0.93)
        self.assertEqual((predicao.model_name, predicao.model_version), ("rf", "3"))
        self.assertIsNone(predicao.flow_id)  # o capture nao publica flow_id

    def test_predicao_acima_do_limiar_vira_alerta_de_ml(self):
        predicao = modelos.MLPrediction.model_validate(mensagem_de_ml(evento_flow()))
        rascunho = decisao.from_prediction(predicao, threshold=0.5)
        self.assertEqual(rascunho.source, "ml")
        self.assertEqual(rascunho.score, 0.93)
        self.assertEqual(rascunho.model_version, "3")

    def test_score_igual_ao_limiar_ja_vira_alerta(self):
        predicao = modelos.MLPrediction.model_validate(
            mensagem_de_ml(evento_flow(), score=0.5)
        )
        self.assertIsNotNone(decisao.from_prediction(predicao, threshold=0.5))

    def test_predicao_abaixo_do_limiar_nao_vira_alerta(self):
        predicao = modelos.MLPrediction.model_validate(
            mensagem_de_ml(evento_flow(), score=0.2)
        )
        self.assertIsNone(decisao.from_prediction(predicao, threshold=0.5))


@unittest.skipUnless(TEM_PYDANTIC, MOTIVO)
class TestSuricataParaAlerts(unittest.TestCase):
    def test_payload_do_publicador_e_aceito_e_origem_final_e_suricata(self):
        payload = publicador.transform_alert(evento_alert())
        self.assertEqual(payload["source"], "regra")  # campo informativo do stream
        alerta = modelos.SuricataAlert.model_validate(payload)
        rascunho = decisao.from_rule(alerta)
        self.assertEqual(rascunho.source, "suricata")  # valor aceito pelo banco
        self.assertEqual(rascunho.signature, "ET SCAN Nmap")
        self.assertEqual(rascunho.severity, "2")
        self.assertEqual(rascunho.flow.flow_id, "1234567890123456")

    def test_alerta_de_regra_nao_depende_do_limiar(self):
        alerta = modelos.SuricataAlert.model_validate(
            publicador.transform_alert(evento_alert())
        )
        self.assertIsNotNone(decisao.from_rule(alerta))


@unittest.skipUnless(TEM_PYDANTIC, MOTIVO)
class TestLigacaoEntreRegraEMl(unittest.TestCase):
    """Sem flow_id no capture, o alerts liga regra e ML pela 5-tupla; tem que bater."""

    def test_a_5_tupla_e_igual_nos_dois_caminhos(self):
        casos = {
            "tcp": {"proto": "TCP"},
            "udp": {"proto": "UDP", "porta_destino": 53},
            "icmp": {"proto": "ICMP"},
        }
        for nome, ajuste in casos.items():
            with self.subTest(nome):
                do_ml = modelos.MLPrediction.model_validate(
                    mensagem_de_ml(evento_flow(**ajuste))
                ).flow()
                da_regra = modelos.SuricataAlert.model_validate(
                    publicador.transform_alert(evento_alert(**ajuste))
                ).flow()
                self.assertEqual(cinco_tupla(do_ml), cinco_tupla(da_regra))

    def test_icmp_usa_porta_zero_nos_dois_lados(self):
        do_ml = modelos.MLPrediction.model_validate(
            mensagem_de_ml(evento_flow(proto="ICMP"))
        ).flow()
        da_regra = modelos.SuricataAlert.model_validate(
            publicador.transform_alert(evento_alert(proto="ICMP"))
        ).flow()
        self.assertEqual((do_ml.src_port, do_ml.dst_port), (0, 0))
        self.assertEqual((da_regra.src_port, da_regra.dst_port), (0, 0))


if __name__ == "__main__":
    unittest.main()
