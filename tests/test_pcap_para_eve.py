"""Testes do estagio simulado do Suricata (tests/_pcap_para_eve.py).

Ele alimenta o teste de integracao; se estiver errado, o teste de integracao
passaria ou falharia pelo motivo errado.
"""

import tempfile
import unittest
from collections import Counter
from pathlib import Path

import _pcap_para_eve as simulado
from _carregar import carregar_modulo

gerador = carregar_modulo("lab/gera_pcap_sintetico.py", "gera_pcap_sintetico")


class TestPcapParaEve(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.pcap = simulado.gerar_pcap_pequeno(gerador, Path(cls._tmp.name) / "p.pcap")
        cls.eventos = simulado.pcap_para_eventos(cls.pcap)
        cls.fluxos = [e for e in cls.eventos if e["event_type"] == "flow"]
        cls.alertas = [e for e in cls.eventos if e["event_type"] == "alert"]

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_pcap_e_pequeno(self):
        self.assertEqual(len(simulado.ler_pcap(self.pcap)), 336)
        self.assertLess(self.pcap.stat().st_size, 64 * 1024)

    def test_pcap_e_deterministico(self):
        with tempfile.TemporaryDirectory() as pasta:
            outro = simulado.gerar_pcap_pequeno(gerador, Path(pasta) / "outro.pcap")
            self.assertEqual(outro.read_bytes(), self.pcap.read_bytes())

    def test_agrupa_em_29_fluxos_com_tuplas_distintas(self):
        self.assertEqual(len(self.fluxos), 29)
        tuplas = {
            (
                e["proto"],
                e["src_ip"],
                e.get("src_port"),
                e["dest_ip"],
                e.get("dest_port"),
            )
            for e in self.fluxos
        }
        self.assertEqual(len(tuplas), 29)
        self.assertEqual(len({e["flow_id"] for e in self.fluxos}), 29)

    def test_fluxos_por_protocolo(self):
        protocolos = Counter(e["proto"] for e in self.fluxos)
        self.assertEqual(protocolos, {"ICMP": 2, "TCP": 26, "UDP": 1})

    def test_ping_flood_tem_muitos_pacotes_e_nenhuma_resposta(self):
        flood = max(self.fluxos, key=lambda e: e["flow"]["pkts_toserver"])
        self.assertEqual(flood["proto"], "ICMP")
        self.assertEqual(flood["flow"]["pkts_toserver"], 150)
        self.assertEqual(flood["flow"]["pkts_toclient"], 0)
        self.assertNotIn("src_port", flood)

    def test_ping_normal_tem_resposta(self):
        normal = [
            e
            for e in self.fluxos
            if e["proto"] == "ICMP" and e["dest_ip"].endswith(".1")
        ]
        self.assertEqual(len(normal), 1)
        self.assertEqual(normal[0]["flow"]["pkts_toserver"], 3)
        self.assertEqual(normal[0]["flow"]["pkts_toclient"], 3)

    def test_sessao_web_e_fechada_e_identificada_como_http(self):
        web = [e for e in self.fluxos if e.get("dest_port") == 80]
        self.assertEqual(len(web), 1)
        self.assertEqual(web[0]["flow"]["state"], "closed")
        self.assertEqual(web[0]["app_proto"], "http")

    def test_alertas_simulados_por_regra(self):
        por_sid = Counter(a["alert"]["signature_id"] for a in self.alertas)
        self.assertEqual(
            por_sid, {simulado.SID_ICMP: 2, simulado.SID_VARREDURA_SYN: 25}
        )

    def test_nem_udp_flood_nem_web_geram_alerta_de_regra(self):
        ids_com_alerta = {a["flow_id"] for a in self.alertas}
        for fluxo in self.fluxos:
            if fluxo["proto"] == "UDP" or fluxo.get("dest_port") == 80:
                self.assertNotIn(fluxo["flow_id"], ids_com_alerta)

    def test_alerta_tem_os_campos_do_formato_eve(self):
        alerta = self.alertas[0]
        for campo in ("timestamp", "flow_id", "src_ip", "dest_ip", "proto", "alert"):
            self.assertIn(campo, alerta)
        for campo in ("signature_id", "signature", "category", "severity", "action"):
            self.assertIn(campo, alerta["alert"])
        self.assertNotIn("flow", alerta)


if __name__ == "__main__":
    unittest.main()
