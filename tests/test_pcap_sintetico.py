"""Testes do gerador de PCAP sintetico (lab/gera_pcap_sintetico.py).

O teste de integracao usa este gerador como fonte do "PCAP pequeno": o arquivo
nao e versionado (regra do README), entao precisa nascer igual em toda execucao.
"""

import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from _carregar import carregar_modulo

gerador = carregar_modulo("lab/gera_pcap_sintetico.py", "gera_pcap_sintetico")
cp = carregar_modulo("services/suricata/cobertura_pareto.py", "cobertura_pareto")

LIMITE_PEQUENO = 5 * 1024 * 1024  # 5 MiB


def gerar(destino):
    with (
        mock.patch.object(sys, "argv", ["gera_pcap_sintetico.py", str(destino)]),
        redirect_stdout(io.StringIO()),
    ):
        gerador.main()


def contar_registros(dados):
    """Percorre o pcap classico e devolve (cabecalho global, numero de pacotes)."""
    cabecalho = struct.unpack("<IHHiIII", dados[:24])
    posicao, pacotes = 24, 0
    while posicao < len(dados):
        _, _, incluido, _ = struct.unpack("<IIII", dados[posicao : posicao + 16])
        posicao += 16 + incluido
        pacotes += 1
    assert posicao == len(dados), "arquivo termina no meio de um registro"
    return cabecalho, pacotes


class TestPcapSintetico(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name)
        self.pcap = self.pasta / "teste.pcap"
        gerar(self.pcap)
        self.cenarios = json.loads(
            self.pcap.with_suffix(".cenarios.json").read_text(encoding="utf-8")
        )

    def test_cabecalho_pcap_classico_ethernet(self):
        cabecalho, _ = contar_registros(self.pcap.read_bytes())
        magico, maior, menor, _, _, _, tipo_enlace = cabecalho
        self.assertEqual(magico, 0xA1B2C3D4)
        self.assertEqual((maior, menor), (2, 4))
        self.assertEqual(tipo_enlace, 1)

    def test_total_de_pacotes_confere_com_o_arquivo_de_cenarios(self):
        _, pacotes = contar_registros(self.pcap.read_bytes())
        self.assertEqual(pacotes, sum(c["pacotes"] for c in self.cenarios))
        self.assertGreater(pacotes, 0)

    def test_e_pequeno_o_bastante_para_o_ci(self):
        self.assertLess(self.pcap.stat().st_size, LIMITE_PEQUENO)

    def test_saida_e_deterministica(self):
        outro = self.pasta / "outro.pcap"
        gerar(outro)
        self.assertEqual(self.pcap.read_bytes(), outro.read_bytes())

    def test_todo_cenario_tem_pacotes_e_tempo_crescente(self):
        for cenario in self.cenarios:
            with self.subTest(categoria=cenario["categoria"]):
                self.assertGreater(cenario["pacotes"], 0)
                self.assertGreaterEqual(cenario["fim_epoch"], cenario["inicio_epoch"])
        inicios = [c["inicio_epoch"] for c in self.cenarios]
        self.assertEqual(inicios, sorted(inicios))

    def test_categorias_pertencem_ao_ranking_pareto(self):
        categorias_do_ranking = {categoria for categoria, _ in cp.RANKING_PARETO}
        for cenario in self.cenarios:
            with self.subTest(categoria=cenario["categoria"]):
                self.assertIn(cenario["categoria"], categorias_do_ranking)

    def test_cobre_as_tres_categorias_prioritarias_80_20(self):
        prioritarias = {c for c, prioritaria in cp.RANKING_PARETO if prioritaria}
        geradas = {c["categoria"] for c in self.cenarios}
        self.assertTrue(prioritarias <= geradas)


if __name__ == "__main__":
    unittest.main()
