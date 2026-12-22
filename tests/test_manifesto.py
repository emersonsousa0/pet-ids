"""Testes unitarios de services/suricata/manifesto.py (manifesto da execucao IDS 14)."""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _carregar import carregar_modulo

manifesto = carregar_modulo("services/suricata/manifesto.py", "manifesto")


class BaseComPasta(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name)

    def escrever(self, nome, conteudo):
        caminho = self.pasta / nome
        if isinstance(conteudo, bytes):
            caminho.write_bytes(conteudo)
        else:
            caminho.write_text(conteudo, encoding="utf-8")
        return caminho


class TestSha256(BaseComPasta):
    def test_hash_conhecido(self):
        arquivo = self.escrever("a.bin", b"abc")
        esperado = hashlib.sha256(b"abc").hexdigest()
        self.assertEqual(manifesto.sha256(arquivo), esperado)
        self.assertTrue(esperado.startswith("ba7816bf"))

    def test_arquivo_maior_que_um_bloco(self):
        conteudo = b"x" * ((1 << 20) + 17)
        arquivo = self.escrever("grande.bin", conteudo)
        self.assertEqual(
            manifesto.sha256(arquivo), hashlib.sha256(conteudo).hexdigest()
        )

    def test_arquivo_inexistente_retorna_none(self):
        self.assertIsNone(manifesto.sha256(self.pasta / "nao_existe"))


class TestSaidaComando(unittest.TestCase):
    def test_captura_a_saida_padrao(self):
        saida = manifesto.saida_comando([sys.executable, "-c", "print('oi')"])
        self.assertEqual(saida, "oi")

    def test_comando_inexistente_retorna_vazio(self):
        self.assertEqual(manifesto.saida_comando(["comando-que-nao-existe-ids"]), "")


class TestBuildInfo(unittest.TestCase):
    def test_extrai_versao_e_features(self):
        respostas = {
            ("suricata", "-V"): "This is Suricata version 8.0.3 RELEASE",
            ("suricata", "--build-info"): "Other: x\nFeatures: AF_PACKET PCAP_SET\n",
        }
        with mock.patch.object(
            manifesto, "saida_comando", side_effect=lambda cmd: respostas[tuple(cmd)]
        ):
            info = manifesto.build_info()
        self.assertEqual(
            info, {"versao": "8.0.3 RELEASE", "features": "AF_PACKET PCAP_SET"}
        )

    def test_sem_suricata_instalado(self):
        with mock.patch.object(manifesto, "saida_comando", return_value=""):
            self.assertEqual(manifesto.build_info(), {"versao": ""})


class TestResumoEve(BaseComPasta):
    def test_conta_eventos_e_regras_do_ultimo_stats(self):
        stats = {
            "event_type": "stats",
            "stats": {
                "decoder": {"pkts": 11627},
                "detect": {
                    "engines": [
                        {"rules_loaded": 100, "rules_failed": 1, "rules_skipped": 2},
                        {"rules_loaded": 50, "rules_failed": 0, "rules_skipped": 0},
                    ]
                },
            },
        }
        linhas = [
            json.dumps({"event_type": "flow"}),
            json.dumps({"event_type": "flow"}),
            "",
            json.dumps({"event_type": "alert"}),
            json.dumps({"event_type": "stats", "stats": {}}),
            json.dumps(stats),
        ]
        eve = self.escrever("eve.json", "\n".join(linhas) + "\n")
        resumo = manifesto.resumo_eve(eve)
        self.assertEqual(
            resumo["eventos_por_tipo"], {"alert": 1, "flow": 2, "stats": 2}
        )
        self.assertEqual(resumo["regras_carregadas"], 150)
        self.assertEqual(resumo["regras_com_falha"], 1)
        self.assertEqual(resumo["regras_ignoradas"], 2)
        self.assertEqual(resumo["pacotes_decodificados"], 11627)

    def test_eve_inexistente_retorna_resumo_vazio(self):
        resumo = manifesto.resumo_eve(self.pasta / "nao_existe.json")
        self.assertEqual(resumo["eventos_por_tipo"], {})
        self.assertEqual(resumo["regras_carregadas"], 0)
        self.assertIsNone(resumo["pacotes_decodificados"])


class TestMain(BaseComPasta):
    def executar(self, com_lock):
        pcap = self.escrever("teste.pcap", b"\xd4\xc3\xb2\xa1pcap-falso")
        config = self.escrever("suricata.yaml", "%YAML 1.1\n")
        regras = self.escrever("suricata.rules", "alert ip any any -> any any ()\n")
        lock = self.pasta / "regras.lock.json"
        if com_lock:
            lock.write_text(json.dumps({"et_open": "11345"}), encoding="utf-8")
        saida = self.pasta / "saida"
        saida.mkdir()
        self.escrever("saida/eve.json", json.dumps({"event_type": "flow"}) + "\n")
        argv = [
            "manifesto.py",
            "--pcap",
            str(pcap),
            "--saida",
            str(saida),
            "--config",
            str(config),
            "--regras",
            str(regras),
            "--regras-lock",
            str(lock),
            "--opcoes",
            "-k none",
        ]
        ambiente = {"IDS_SURICATA_IMAGEM": "pet-ids/suricata:8.0.3"}
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(manifesto, "saida_comando", return_value=""),
            mock.patch.dict(os.environ, ambiente),
        ):
            manifesto.main()
        destino = saida / "execucao.json"
        return json.loads(destino.read_text(encoding="utf-8")), pcap, config

    def test_registra_hashes_versoes_e_contagens(self):
        dados, pcap, config = self.executar(com_lock=True)
        self.assertEqual(dados["task"], "IDS 14")
        self.assertRegex(dados["gerado_em"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(dados["pcap"]["arquivo"], "teste.pcap")
        self.assertEqual(dados["pcap"]["bytes"], pcap.stat().st_size)
        self.assertEqual(dados["pcap"]["sha256"], manifesto.sha256(pcap))
        self.assertEqual(dados["configuracao"]["sha256"], manifesto.sha256(config))
        self.assertEqual(dados["configuracao"]["opcoes_linha_de_comando"], "-k none")
        self.assertEqual(dados["regras"]["lock"], {"et_open": "11345"})
        self.assertEqual(dados["suricata"]["imagem_docker"], "pet-ids/suricata:8.0.3")
        self.assertEqual(dados["eve"]["eventos_por_tipo"], {"flow": 1})

    def test_sem_arquivo_de_lock_grava_lock_vazio(self):
        dados, _, _ = self.executar(com_lock=False)
        self.assertEqual(dados["regras"]["lock"], {})


if __name__ == "__main__":
    unittest.main()
