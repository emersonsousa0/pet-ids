"""Mock do teste de integracao (IDS 21): PCAP -> ... -> alertas no banco.

Nao prova que os servicos reais funcionam (eles ainda nao existem na main).
Prova e fixa o CONTRATO que o teste real vai exigir: campos que passam pelo
Redis, origem dos alertas, limiar, versao do modelo e vinculo com o fluxo.
Veja as premissas em _pipeline_mock.py.
"""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import _pipeline_mock as pipeline
from _carregar import carregar_modulo, valores_permitidos_source

gerador = carregar_modulo("lab/gera_pcap_sintetico.py", "gera_pcap_sintetico")


class BaseDoPipeline(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name)
        self.eve = pipeline.escrever_eve(self.pasta / "eve.json")

    def executar(self, **opcoes):
        return pipeline.executar_pipeline(self.eve, **opcoes)

    @staticmethod
    def da_origem(banco, origem):
        return [a for a in banco.alerts if a["source"] == origem]


class TestEntradaDoPipeline(BaseDoPipeline):
    def test_pcap_pequeno_e_gerado_pelo_laboratorio(self):
        destino = self.pasta / "pequeno.pcap"
        argv = ["gera_pcap_sintetico.py", str(destino)]
        with mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
            gerador.main()
        self.assertTrue(destino.exists())
        self.assertLess(destino.stat().st_size, 5 * 1024 * 1024)


class TestCriterioDeAceitacao(BaseDoPipeline):
    def test_termina_com_alertas_de_regra_e_de_ml_no_banco(self):
        _, banco, _ = self.executar()
        self.assertGreaterEqual(len(self.da_origem(banco, "suricata")), 1)
        self.assertGreaterEqual(len(self.da_origem(banco, "ml")), 1)

    def test_origens_gravadas_sao_as_aceitas_pelo_banco(self):
        _, banco, _ = self.executar()
        origens = {a["source"] for a in banco.alerts}
        self.assertLessEqual(origens, valores_permitidos_source())

    def test_traducao_de_origem_cobre_apenas_valores_do_banco(self):
        self.assertLessEqual(
            set(pipeline.MAPA_ORIGEM.values()), valores_permitidos_source()
        )


class TestContratoDosStreams(BaseDoPipeline):
    def test_captura_publica_um_registro_por_fluxo_com_as_colunas_do_extrator(self):
        redis, _, _ = self.executar()
        mensagens = redis.xrange(pipeline.STREAM_FLUXOS)
        self.assertEqual(len(mensagens), 3)
        for _, campos in mensagens:
            self.assertTrue(set(pipeline.transforma_eve.FIELDNAMES) <= set(campos))
            self.assertIn("flow_id_eve", campos)

    def test_redis_guarda_somente_texto(self):
        redis, _, _ = self.executar()
        for stream in (
            pipeline.STREAM_FLUXOS,
            pipeline.STREAM_REGRAS,
            pipeline.STREAM_ML,
        ):
            for _, campos in redis.xrange(stream):
                for valor in campos.values():
                    self.assertIsInstance(valor, str)

    def test_alerta_de_regra_chega_ao_stream_com_source_regra(self):
        redis, _, _ = self.executar()
        origens = {c["source"] for _, c in redis.xrange(pipeline.STREAM_REGRAS)}
        self.assertEqual(origens, {"regra"})


class TestAlertasDeMl(BaseDoPipeline):
    def test_somente_fluxos_suspeitos_geram_alerta_de_ml(self):
        _, banco, _ = self.executar()
        suspeitos = {
            banco.flows[a["flow_id"]]["dst_port"] for a in self.da_origem(banco, "ml")
        }
        self.assertEqual(suspeitos, {0, 53})

    def test_alerta_de_ml_registra_score_limiar_e_versao_do_modelo(self):
        _, banco, _ = self.executar(limiar=0.5)
        for alerta in self.da_origem(banco, "ml"):
            with self.subTest(fluxo=alerta["flow_id"]):
                self.assertEqual(alerta["metadata"]["modelo_versao"], "falso-1")
                self.assertEqual(alerta["metadata"]["limiar"], 0.5)
                self.assertGreaterEqual(alerta["metadata"]["score"], 0.5)

    def test_limiar_alto_suprime_alertas_de_ml_mas_nao_os_de_regra(self):
        _, banco, _ = self.executar(limiar=0.99)
        self.assertEqual(self.da_origem(banco, "ml"), [])
        self.assertEqual(len(self.da_origem(banco, "suricata")), 3)


class TestVinculoComFluxos(BaseDoPipeline):
    def test_alertas_apontam_para_fluxos_gravados(self):
        _, banco, _ = self.executar()
        for alerta in banco.alerts:
            if alerta["flow_id"] is not None:
                self.assertIn(alerta["flow_id"], banco.flows)

    def test_alerta_de_regra_com_fluxo_desconhecido_fica_sem_vinculo(self):
        _, banco, _ = self.executar()
        sem_fluxo = [a for a in banco.alerts if a["flow_id"] is None]
        self.assertEqual([a["metadata"]["signature_id"] for a in sem_fluxo], [2009582])

    def test_banco_falso_reproduz_as_restricoes_da_migracao(self):
        _, banco, _ = self.executar()
        with self.assertRaises(ValueError):
            banco.inserir_alerta(
                flow_id=None, source="regra", signature="x", severity=None, metadata={}
            )
        with self.assertRaises(ValueError):
            banco.inserir_alerta(
                flow_id=12345, source="ml", signature="x", severity=None, metadata={}
            )


class TestFluxoInvalido(BaseDoPipeline):
    def test_fluxo_invalido_e_rejeitado_e_registrado(self):
        invalido = {"flow_id_eve": "2000", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}
        redis, banco, inferencia = self.executar(extras_no_stream=[invalido])
        self.assertEqual(len(inferencia.rejeitados), 1)
        self.assertIn("src_port", inferencia.rejeitados[0]["motivo"])
        classificados = {c["flow_id_eve"] for _, c in redis.xrange(pipeline.STREAM_ML)}
        self.assertNotIn("2000", classificados)
        self.assertEqual(len(banco.flows), 3)

    def test_valores_negativos_ou_nao_numericos_sao_rejeitados(self):
        base = {c: "1" for c in pipeline.COLUNAS_NUMERICAS}
        base.update(src_ip="a", dst_ip="b")
        self.assertIsNone(pipeline.validar_fluxo(base))
        self.assertEqual(
            pipeline.validar_fluxo({**base, "dur": "-1"}), "dur negativo"
        )
        self.assertIn("sbytes", pipeline.validar_fluxo({**base, "sbytes": "abc"}))
        self.assertEqual(pipeline.validar_fluxo({**base, "src_ip": ""}), "ip ausente")


if __name__ == "__main__":
    unittest.main()
