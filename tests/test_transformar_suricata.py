"""Testes unitarios de scripts/transformar_suricata.py (eve.json -> varios CSVs)."""

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from _carregar import carregar_modulo

suricata = carregar_modulo("scripts/transformar_suricata.py", "transformar_suricata")

EVENTOS = [
    {
        "timestamp": "2025-08-20T16:00:05.000000+00:00",
        "event_type": "flow",
        "flow_id": 1,
        "src_ip": "192.168.56.102",
        "src_port": 41000,
        "dest_ip": "192.168.56.101",
        "dest_port": 80,
        "proto": "TCP",
        "flow": {
            "pkts_toserver": 10,
            "pkts_toclient": 5,
            "bytes_toserver": 1000,
            "bytes_toclient": 500,
            "start": "2025-08-20T16:00:00+00:00",
            "end": "2025-08-20T16:00:02+00:00",
            "state": "closed",
        },
        "tcp": {"tcp_flags": "1b"},
    },
    {
        "event_type": "alert",
        "flow_id": 1,
        "src_ip": "192.168.56.102",
        "dest_ip": "192.168.56.101",
        "proto": "ICMP",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": 2100366,
            "rev": 8,
            "signature": "GPL ICMP_INFO PING *NIX",
            "category": "Misc activity",
            "severity": 3,
        },
    },
    {
        "event_type": "http",
        "flow_id": 1,
        "app_proto": "http",
        "http": {
            "hostname": "alvo.local",
            "url": "/index.html",
            "http_method": "GET",
            "status": 200,
        },
    },
    {
        "event_type": "dns",
        "flow_id": 2,
        "dns": {
            "type": "query",
            "queries": [
                {"rrname": "a.example", "rrtype": "A"},
                {"rrname": "b.example", "rrtype": "AAAA"},
            ],
        },
    },
]


def ler_csv(caminho):
    with caminho.open(newline="", encoding="utf-8") as arquivo:
        return list(csv.DictReader(arquivo, delimiter=";"))


class TestFuncoesAuxiliares(unittest.TestCase):
    def test_calcular_duracao(self):
        inicio = "2025-08-20T16:00:00+00:00"
        fim = "2025-08-20T16:00:02+00:00"
        self.assertEqual(suricata.calcular_duracao(inicio, fim), 2.0)

    def test_duracao_nunca_e_negativa(self):
        inicio = "2025-08-20T16:00:02+00:00"
        fim = "2025-08-20T16:00:00+00:00"
        self.assertEqual(suricata.calcular_duracao(inicio, fim), 0)

    def test_duracao_aceita_fuso_sem_dois_pontos_do_suricata(self):
        inicio = "2025-08-20T16:00:00.000000+0000"
        fim = "2025-08-20T16:00:02.500000+0000"
        self.assertEqual(suricata.calcular_duracao(inicio, fim), 2.5)

    def test_duracao_invalida_retorna_none(self):
        for inicio, fim in ((None, "x"), ("x", None), ("x", "y"), ("", "")):
            with self.subTest(inicio=inicio, fim=fim):
                self.assertIsNone(suricata.calcular_duracao(inicio, fim))

    def test_numero(self):
        casos = [("3", 3.0), (0, 0.0), (2.5, 2.5), (None, None), ("", None)]
        for valor, esperado in casos:
            with self.subTest(valor=valor):
                self.assertEqual(suricata.numero(valor), esperado)
        self.assertIsNone(suricata.numero("x"))


class TestTransformar(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name)
        self.entrada = self.pasta / "eve.json"
        # O script usa caminhos fixos em constantes de modulo; os testes as trocam.
        self._original = (suricata.ARQUIVO_ENTRADA, suricata.PASTA_SAIDA)
        suricata.ARQUIVO_ENTRADA = str(self.entrada)
        suricata.PASTA_SAIDA = self.pasta
        self.addCleanup(self.restaurar)

    def restaurar(self):
        suricata.ARQUIVO_ENTRADA, suricata.PASTA_SAIDA = self._original

    def executar(self):
        saida = io.StringIO()
        with redirect_stdout(saida):
            suricata.transformar()
        return saida.getvalue()

    def test_gera_os_quatro_csvs(self):
        linhas = [json.dumps(e) for e in EVENTOS] + ["{quebrado"]
        self.entrada.write_text("\n".join(linhas) + "\n", encoding="utf-8")
        texto = self.executar()

        fluxos = ler_csv(self.pasta / "fluxos_suricata.csv")
        alertas = ler_csv(self.pasta / "alertas_suricata.csv")
        apps = ler_csv(self.pasta / "eventos_aplicacao_suricata.csv")
        resumo = ler_csv(self.pasta / "resumo_eventos.csv")

        self.assertEqual(len(fluxos), 1)
        self.assertEqual(fluxos[0]["dur_calculada_s"], "2.0")
        self.assertEqual(fluxos[0]["sload_bytes_s"], "500.0")
        self.assertEqual(fluxos[0]["smeansz_bytes_pkt"], "100.0")
        self.assertEqual(fluxos[0]["tcp_flags"], "1b")

        self.assertEqual(len(alertas), 1)
        self.assertEqual(alertas[0]["signature_id"], "2100366")
        self.assertEqual(alertas[0]["signature"], "GPL ICMP_INFO PING *NIX")

        self.assertEqual([a["event_type"] for a in apps], ["http", "dns"])
        self.assertEqual(apps[0]["hostname"], "alvo.local")
        self.assertEqual(apps[1]["dns_rrname"], "a.example, b.example")
        self.assertEqual(apps[1]["dns_rrtype"], "A, AAAA")

        contagem = {linha["tipo_evento"]: linha["quantidade"] for linha in resumo}
        self.assertEqual(
            contagem, {"alert": "1", "dns": "1", "flow": "1", "http": "1"}
        )
        self.assertIn("Linhas JSON invalidas: 1", texto)

    def test_fluxo_sem_duracao_deixa_cargas_vazias(self):
        evento = json.loads(json.dumps(EVENTOS[0]))
        del evento["flow"]["end"]
        self.entrada.write_text(json.dumps(evento) + "\n", encoding="utf-8")
        self.executar()
        fluxo = ler_csv(self.pasta / "fluxos_suricata.csv")[0]
        self.assertEqual(fluxo["dur_calculada_s"], "")
        self.assertEqual(fluxo["sload_bytes_s"], "")

    def test_arquivo_inexistente_avisa_e_nao_gera_csv(self):
        texto = self.executar()
        self.assertIn("ERRO", texto)
        self.assertEqual(list(self.pasta.glob("*.csv")), [])


if __name__ == "__main__":
    unittest.main()
