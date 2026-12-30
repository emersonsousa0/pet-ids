"""Teste de integracao (IDS 21): PCAP pequeno ate os alertas no banco.

Roda o codigo REAL dos servicos, na ordem do pipeline:

    PCAP --(Suricata)--> eve.json --+--> capture ---> ids:flows ---> inference
                                    |                                   |
                                    +--> publicador --> ids:suricata_alerts
                                                        ids:ml_predictions
                                                                 |
                                       PostgreSQL <---------- alerts

O que NAO e real:
- o Suricata: o eve.json sai de tests/_pcap_para_eve.py (regras SIMULADAS). Para usar
  o eve.json de uma execucao real do Suricata sobre qualquer PCAP, defina IDS_EVE
  (ex.: data/suricata/sintetico_pareto-laboratorio/eve.json); as contagens exatas
  do cenario simulado sao desligadas nesse modo;
- o Redis (fakeredis, em memoria) e o modelo de ML (regra simples sobre as features).

Precisa de TEST_DATABASE_URL (PostgreSQL 15+), Python 3.11+ e das dependencias de
services/alerts/requirements-dev.txt. Sem isso, e pulado com o motivo.
"""

import contextlib
import importlib
import io
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path

import _pcap_para_eve as simulado
from _carregar import carregar_modulo, ler_todas_as_migracoes, tem_modulo

DSN = os.environ.get("TEST_DATABASE_URL", "")
EVE_REAL = os.environ.get("IDS_EVE", "")
DEPENDENCIAS = ("pydantic", "redis", "fakeredis", "psycopg")
FALTANDO = [d for d in DEPENDENCIAS if not tem_modulo(d)]
PRONTO = bool(DSN) and not FALTANDO
if not DSN:
    MOTIVO = "defina TEST_DATABASE_URL (PostgreSQL 15+)"
else:
    MOTIVO = f"faltam: {', '.join(FALTANDO)} (services/alerts/requirements-dev.txt)"

if not FALTANDO:
    import fakeredis
    import psycopg

    captura = importlib.import_module("services.capture.capture_stream")
    predictor = importlib.import_module("services.inference.predictor")
    publicador = importlib.import_module("services.suricata.publisher")
    config = importlib.import_module("services.alerts.alerts_service.config")
    consumidor = importlib.import_module("services.alerts.alerts_service.consumer")

LIMIAR = 0.5
STREAM_DE_ALERTAS_INVALIDOS = "alerts.dead"


class ProcessoConcluido:
    """O Suricata ja terminou: o capture le o eve.json inteiro e para."""

    def poll(self):
        return 0


class ModeloDeTeste:
    """Sem ML de verdade: suspeita de fluxo com muitos pacotes e nenhuma resposta."""

    def predict_proba(self, linhas):
        saida = []
        for features in linhas:
            suspeito = features["spkts"] >= 100 and features["dpkts"] == 0
            probabilidade = 0.95 if suspeito else 0.05
            saida.append([1 - probabilidade, probabilidade])
        return saida


def contar_eventos(eve, tipo):
    total = 0
    for linha in eve.read_text(encoding="utf-8").splitlines():
        if linha.strip() and json.loads(linha).get("event_type") == tipo:
            total += 1
    return total


@unittest.skipUnless(PRONTO, MOTIVO)
class TestPipelineDoPcapAoBanco(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.simulado = not EVE_REAL
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        pasta = Path(tmp.name)

        # 0. PCAP pequeno e eve.json (Suricata simulado, ou o eve real do IDS_EVE)
        gerador = carregar_modulo("lab/gera_pcap_sintetico.py", "gera_pcap_sintetico")
        cls.pcap = simulado.gerar_pcap_pequeno(gerador, pasta / "pequeno.pcap")
        cls.eve = Path(EVE_REAL) if EVE_REAL else pasta / "eve.json"
        if cls.simulado:
            simulado.escrever_eve(cls.pcap, cls.eve)
        cls.fluxos_no_eve = contar_eventos(cls.eve, "flow")
        cls.alertas_no_eve = contar_eventos(cls.eve, "alert")

        cls.redis = fakeredis.FakeStrictRedis(decode_responses=True)
        with contextlib.redirect_stdout(io.StringIO()):
            # 1. capture: eve.json -> ids:flows
            cls.publicados_pelo_capture = captura.tail_and_publish(
                eve_path=cls.eve,
                client=cls.redis,
                stream=predictor.FLOWS_STREAM,
                maxlen=None,
                poll_interval=0,
                proc=ProcessoConcluido(),
            )
            # 2. publicador do Suricata: eve.json -> ids:suricata_alerts
            cls.contagem_do_publicador = publicador.process_eve_file(
                cls.eve, publicador.RedisStreamPublisher(cls.redis)
            )
            # 3. inference: ids:flows -> ids:ml_predictions
            trabalhador = predictor.InferenceWorker(
                cls.redis, ModeloDeTeste(), model_name="ids-rf", model_version="1"
            )
            trabalhador.ensure_group()
            cls.inferencia = {"classified": 0, "rejected": 0}
            while True:
                lote = trabalhador.run_once(count=50, block_ms=10)
                if not any(lote.values()):
                    break
                for chave, valor in lote.items():
                    cls.inferencia[chave] += valor

        # 4. alerts: os dois streams -> PostgreSQL (esquema isolado deste teste)
        cls.conexao = psycopg.connect(DSN, autocommit=True)
        cls.addClassCleanup(cls.conexao.close)
        esquema = f"pipeline_{uuid.uuid4().hex[:12]}"
        cls.conexao.execute(f"CREATE SCHEMA {esquema}")
        cls.addClassCleanup(
            lambda: cls.conexao.execute(f"DROP SCHEMA {esquema} CASCADE")
        )
        cls.conexao.execute(f"SET search_path TO {esquema}")
        for _, sql in ler_todas_as_migracoes():
            cls.conexao.execute(sql)

        cls.settings = config.Settings(
            database_url=DSN, threshold=LIMIAR, block_ms=10, batch_size=500
        )
        consumidor.ensure_groups(cls.redis, cls.settings)
        cls.mensagens_do_alerts = 0
        while True:
            processadas = consumidor.process_batch(
                cls.redis, cls.conexao, cls.settings
            )
            if processadas == 0:
                break
            cls.mensagens_do_alerts += processadas

    def consultar(self, sql, parametros=()):
        return self.conexao.execute(sql, parametros).fetchall()

    def alertas_por_origem(self):
        linhas = self.consultar("SELECT source, count(*) FROM alerts GROUP BY source")
        return dict(linhas)

    # --- etapas anteriores ao banco -------------------------------------------

    def test_entrada_e_um_pcap_pequeno(self):
        self.assertLess(self.pcap.stat().st_size, 64 * 1024)

    def test_capture_publica_um_fluxo_por_evento_flow(self):
        self.assertGreater(self.fluxos_no_eve, 0)
        self.assertEqual(self.publicados_pelo_capture, self.fluxos_no_eve)
        self.assertEqual(self.redis.xlen(predictor.FLOWS_STREAM), self.fluxos_no_eve)

    def test_publicador_envia_todos_os_alertas_do_eve(self):
        self.assertEqual(self.contagem_do_publicador["alerts"], self.alertas_no_eve)
        self.assertEqual(
            self.redis.xlen(publicador.ALERTS_STREAM), self.alertas_no_eve
        )

    def test_inference_classifica_todos_os_fluxos(self):
        total = self.inferencia["classified"] + self.inferencia["rejected"]
        self.assertEqual(total, self.fluxos_no_eve)
        self.assertEqual(
            self.redis.xlen(predictor.PREDICTIONS_STREAM), self.inferencia["classified"]
        )

    def test_nenhum_fluxo_do_cenario_simulado_e_rejeitado(self):
        if not self.simulado:
            self.skipTest("o eve.json real pode ter fluxos sem timestamps")
        self.assertEqual(self.inferencia["rejected"], 0)
        self.assertEqual(self.redis.xlen(predictor.INVALID_STREAM), 0)

    # --- criterio de aceitacao -------------------------------------------------

    def test_termina_com_alertas_de_regra_e_de_ml_no_banco(self):
        origens = self.alertas_por_origem()
        self.assertGreaterEqual(origens.get("suricata", 0), 1)
        self.assertGreaterEqual(origens.get("ml", 0), 1)

    def test_alerts_consumiu_os_dois_streams(self):
        esperado = self.alertas_no_eve + self.inferencia["classified"]
        self.assertEqual(self.mensagens_do_alerts, esperado)

    # --- conteudo dos alertas --------------------------------------------------

    def test_alertas_de_ml_registram_modelo_score_e_limiar(self):
        linhas = self.consultar(
            "SELECT a.score, a.metadata, m.model_name, m.version "
            "FROM alerts a JOIN model_versions m ON m.id = a.model_version_id "
            "WHERE a.source = 'ml'"
        )
        self.assertGreaterEqual(len(linhas), 1)
        for score, metadados, modelo, versao in linhas:
            self.assertGreaterEqual(score, LIMIAR)
            self.assertEqual(metadados["threshold"], LIMIAR)
            self.assertEqual((modelo, versao), ("ids-rf", "1"))

    def test_toda_predicao_de_ml_e_gravada_mesmo_sem_virar_alerta(self):
        (total, com_fluxo) = self.consultar(
            "SELECT count(*), count(flow_id) FROM ml_predictions"
        )[0]
        self.assertEqual(total, self.inferencia["classified"])
        self.assertEqual(com_fluxo, total)
        anomalas = self.consultar(
            "SELECT flow_id FROM ml_predictions WHERE is_anomaly ORDER BY flow_id"
        )
        com_alerta = self.consultar(
            "SELECT flow_id FROM alerts WHERE source = 'ml' ORDER BY flow_id"
        )
        self.assertEqual(anomalas, com_alerta)

    def test_fluxo_normal_fica_no_banco_sem_alerta(self):
        if not self.simulado:
            self.skipTest("contagens exatas valem so para o eve.json simulado")
        sem_alerta = self.consultar(
            "SELECT f.protocol, f.dst_port, p.is_anomaly FROM flows f "
            "JOIN ml_predictions p ON p.flow_id = f.id "
            "WHERE NOT EXISTS (SELECT 1 FROM alerts a WHERE a.flow_id = f.id)"
        )
        self.assertEqual(sem_alerta, [("TCP", 80, False)])  # a sessao web

    def test_alertas_de_regra_trazem_assinatura_e_nao_tem_modelo(self):
        linhas = self.consultar(
            "SELECT signature, score, model_version_id FROM alerts "
            "WHERE source = 'suricata'"
        )
        self.assertGreaterEqual(len(linhas), 1)
        for assinatura, score, modelo in linhas:
            self.assertTrue(assinatura)
            self.assertIsNone(score)
            self.assertIsNone(modelo)

    def test_todo_alerta_esta_ligado_a_um_fluxo(self):
        (sem_fluxo,) = self.consultar(
            "SELECT count(*) FROM alerts WHERE flow_id IS NULL"
        )[0]
        self.assertEqual(sem_fluxo, 0)

    def test_nenhuma_mensagem_foi_para_o_dead_letter_nem_ficou_pendente(self):
        self.assertEqual(self.redis.xlen(STREAM_DE_ALERTAS_INVALIDOS), 0)
        for stream in (self.settings.rule_stream, self.settings.ml_stream):
            pendentes = self.redis.xpending(stream, self.settings.group)["pending"]
            self.assertEqual(pendentes, 0)

    def test_reprocessar_nao_duplica_alertas_nem_predicoes(self):
        antes = self.alertas_por_origem()
        predicoes = self.consultar("SELECT count(*) FROM ml_predictions")
        consumidor.process_pending(self.redis, self.conexao, self.settings)
        consumidor.process_batch(self.redis, self.conexao, self.settings)
        self.assertEqual(self.alertas_por_origem(), antes)
        self.assertEqual(
            self.consultar("SELECT count(*) FROM ml_predictions"), predicoes
        )

    # --- cenario simulado (contagens exatas) ----------------------------------

    def test_cenario_simulado_gera_27_alertas_de_regra_e_2_de_ml(self):
        if not self.simulado:
            self.skipTest("contagens exatas valem so para o eve.json simulado")
        self.assertEqual(self.alertas_por_origem(), {"suricata": 27, "ml": 2})
        self.assertEqual(self.redis.xlen(predictor.PREDICTIONS_STREAM), 29)

    def test_regra_e_ml_do_mesmo_fluxo_compartilham_a_linha_de_flows(self):
        if not self.simulado:
            self.skipTest("contagens exatas valem so para o eve.json simulado")
        compartilhados = self.consultar(
            "SELECT f.protocol, f.dst_port FROM alerts a "
            "JOIN flows f ON f.id = a.flow_id GROUP BY f.id "
            "HAVING count(DISTINCT a.source) = 2"
        )
        self.assertEqual(compartilhados, [("ICMP", 0)])  # o ping flood
        # 27 com alerta de regra + a inundacao UDP (so ML) + a sessao web normal,
        # que nao vira alerta mas tem a predicao gravada em ml_predictions.
        (fluxos,) = self.consultar("SELECT count(*) FROM flows")[0]
        self.assertEqual(fluxos, 29)

    def test_ml_pega_a_inundacao_udp_que_nenhuma_regra_viu(self):
        if not self.simulado:
            self.skipTest("contagens exatas valem so para o eve.json simulado")
        ml = self.consultar(
            "SELECT f.protocol, f.dst_port FROM alerts a "
            "JOIN flows f ON f.id = a.flow_id WHERE a.source = 'ml' "
            "ORDER BY f.protocol"
        )
        self.assertEqual(ml, [("ICMP", 0), ("UDP", 1900)])


@unittest.skipIf(FALTANDO, MOTIVO)
class TestNomesDosStreams(unittest.TestCase):
    """Os tres servicos precisam usar os mesmos nomes de stream por padrao."""

    def test_fluxos(self):
        self.assertEqual(predictor.FLOWS_STREAM, "ids:flows")

    def test_predicoes_de_ml(self):
        self.assertEqual(predictor.PREDICTIONS_STREAM, config.Settings().ml_stream)

    def test_alertas_de_regra(self):
        self.assertEqual(publicador.ALERTS_STREAM, config.Settings().rule_stream)


if __name__ == "__main__":
    unittest.main()
