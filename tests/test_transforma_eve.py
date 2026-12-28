"""Testes unitarios de scripts/transforma_eve.py (eve.json -> CSV de fluxos)."""

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from _carregar import carregar_modulo

eve = carregar_modulo("scripts/transforma_eve.py", "transforma_eve")

INICIO = 1755705600.0  # 2025-08-20 16:00:00 UTC


def evento_fluxo():
    return {
        "timestamp": "2025-08-20T16:00:05.000000+0000",
        "event_type": "flow",
        "src_ip": "192.168.56.102",
        "src_port": 41000,
        "dest_ip": "192.168.56.101",
        "dest_port": 80,
        "proto": "TCP",
        "app_proto": "http",
        "flow": {
            "pkts_toserver": 10,
            "pkts_toclient": 5,
            "bytes_toserver": 1000,
            "bytes_toclient": 500,
            "start": "2025-08-20T16:00:00.000000+0000",
            "end": "2025-08-20T16:00:02.000000+0000",
            "state": "closed",
        },
    }


class TestParseIsoSeconds(unittest.TestCase):
    def test_formato_do_suricata_com_fracao(self):
        valor = eve.parse_iso_seconds("2025-08-20T16:00:00.000000+0000")
        self.assertEqual(valor, INICIO)

    def test_formato_sem_fracao(self):
        self.assertEqual(eve.parse_iso_seconds("2025-08-20T16:00:00+0000"), INICIO)

    def test_fuso_com_dois_pontos(self):
        self.assertEqual(eve.parse_iso_seconds("2025-08-20T16:00:00+00:00"), INICIO)

    def test_valores_invalidos_retornam_none(self):
        for valor in (None, "", "nao e data", 123, 1.5):
            with self.subTest(valor=valor):
                self.assertIsNone(eve.parse_iso_seconds(valor))


class TestSafeIntEDiv(unittest.TestCase):
    def test_safe_int_converte_e_usa_padrao(self):
        casos = [
            ("12", 0, 12),
            (12.7, 0, 12),
            (None, 0, 0),
            (True, 0, 0),
            ("abc", 7, 7),
            ([], 3, 3),
        ]
        for valor, padrao, esperado in casos:
            with self.subTest(valor=valor):
                self.assertEqual(eve.safe_int(valor, padrao), esperado)

    def test_safe_div(self):
        self.assertEqual(eve.safe_div(10, 2), 5)
        self.assertEqual(eve.safe_div(10, 0), 0.0)
        self.assertEqual(eve.safe_div(10, None), 0.0)


class TestBuildRow(unittest.TestCase):
    def test_colunas_seguem_a_ordem_do_contrato_do_extrator(self):
        linha = eve.build_row(evento_fluxo())
        self.assertEqual(list(linha), eve.FIELDNAMES)

    def test_mapeia_identificacao_do_fluxo(self):
        linha = eve.build_row(evento_fluxo())
        self.assertEqual(linha["src_ip"], "192.168.56.102")
        self.assertEqual(linha["dst_ip"], "192.168.56.101")
        self.assertEqual(linha["src_port"], 41000)
        self.assertEqual(linha["dst_port"], 80)
        self.assertEqual(linha["proto"], "TCP")
        self.assertEqual(linha["service"], "http")
        self.assertEqual(linha["state"], "closed")

    def test_calcula_duracao_cargas_e_tamanhos_medios(self):
        linha = eve.build_row(evento_fluxo())
        self.assertEqual(linha["stime"], "1755705600.000000")
        self.assertEqual(linha["ltime"], "1755705602.000000")
        self.assertEqual(linha["dur"], 2.0)
        self.assertEqual(linha["sload"], 500.0)
        self.assertEqual(linha["dload"], 250.0)
        self.assertEqual(linha["smeansz"], 100.0)
        self.assertEqual(linha["dmeansz"], 100.0)

    def test_nao_forja_rotulo(self):
        self.assertEqual(eve.build_row(evento_fluxo())["Label"], "")

    def test_evento_sem_bloco_flow_usa_zeros(self):
        evento = evento_fluxo()
        del evento["flow"]
        linha = eve.build_row(evento)
        for coluna in ("dur", "sbytes", "dbytes", "spkts", "dpkts", "sload", "dload"):
            with self.subTest(coluna=coluna):
                self.assertEqual(linha[coluna], 0)
        self.assertEqual(linha["stime"], "")
        self.assertEqual(linha["state"], "")

    def test_fim_antes_do_inicio_nao_gera_duracao_negativa(self):
        evento = evento_fluxo()
        evento["flow"]["end"] = "2025-08-20T15:59:00.000000+0000"
        self.assertEqual(eve.build_row(evento)["dur"], 0.0)

    def test_duracao_zero_zera_as_cargas(self):
        evento = evento_fluxo()
        evento["flow"]["end"] = evento["flow"]["start"]
        linha = eve.build_row(evento)
        self.assertEqual(linha["sload"], 0.0)
        self.assertEqual(linha["dload"], 0.0)

    def test_sem_pacotes_zera_tamanho_medio(self):
        evento = evento_fluxo()
        evento["flow"]["pkts_toclient"] = 0
        self.assertEqual(eve.build_row(evento)["dmeansz"], 0.0)

    def test_is_sm_ips_ports(self):
        evento = evento_fluxo()
        self.assertEqual(eve.build_row(evento)["is_sm_ips_ports"], 0)
        evento["dest_ip"] = evento["src_ip"]
        evento["dest_port"] = evento["src_port"]
        self.assertEqual(eve.build_row(evento)["is_sm_ips_ports"], 1)


class TestTransformEve(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name)

    def escrever_eve(self, linhas):
        caminho = self.pasta / "eve.json"
        caminho.write_text("\n".join(linhas) + "\n", encoding="utf-8")
        return caminho

    def test_grava_somente_eventos_flow_e_conta_json_invalido(self):
        entrada = self.escrever_eve(
            [
                json.dumps(evento_fluxo()),
                json.dumps({"event_type": "alert", "alert": {}}),
                "",
                "{json quebrado",
                json.dumps([1, 2, 3]),
            ]
        )
        saida = self.pasta / "nova_pasta" / "fluxos.csv"
        erros = io.StringIO()
        with redirect_stderr(erros):
            gravadas, invalidas = eve.transform_eve(entrada, saida)

        self.assertEqual((gravadas, invalidas), (1, 1))
        self.assertIn("linha 4", erros.getvalue())
        with saida.open(newline="", encoding="utf-8") as arquivo:
            leitor = csv.DictReader(arquivo)
            linhas = list(leitor)
            self.assertEqual(leitor.fieldnames, eve.FIELDNAMES)
        self.assertEqual(len(linhas), 1)
        self.assertEqual(linhas[0]["dur"], "2.0")
        self.assertEqual(linhas[0]["Label"], "")

    def test_arquivo_sem_fluxos_gera_apenas_cabecalho(self):
        entrada = self.escrever_eve([json.dumps({"event_type": "stats"})])
        saida = self.pasta / "fluxos.csv"
        self.assertEqual(eve.transform_eve(entrada, saida), (0, 0))
        conteudo = saida.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(conteudo, [",".join(eve.FIELDNAMES)])


if __name__ == "__main__":
    unittest.main()
