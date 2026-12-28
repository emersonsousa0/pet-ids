"""Testes do servico capture (IDS 16): services/capture/capture_stream.py.

Complementam services/capture/test_capture_stream.py (que cobre so normalize_proto,
safe_div e um caso de build_row) com a publicacao no Redis, a leitura incremental
do eve.json, a reconexao, o main e a coerencia com o contrato de features.
"""

import contextlib
import csv
import importlib
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _carregar import RAIZ, carregar_modulo, garantir_redis

garantir_redis()
captura = importlib.import_module("services.capture.capture_stream")
transforma_eve = carregar_modulo("scripts/transforma_eve.py", "transforma_eve")


def evento_flow(porta_origem=40000, **ajustes):
    evento = {
        "event_type": "flow",
        "src_ip": "192.168.56.102",
        "src_port": porta_origem,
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
    evento.update(ajustes)
    return evento


class RedisFalso:
    """Registra os XADD como o capture os faz: xadd(name=..., fields=..., **kw)."""

    def __init__(self):
        self.chamadas = []

    def xadd(self, name, fields, **opcoes):
        self.chamadas.append({"stream": name, "campos": fields, "opcoes": opcoes})
        return f"{len(self.chamadas)}-0"


class ProcessoFalso:
    """Imita o Popen do Suricata: cada poll() executa uma acao e devolve seu valor.

    Uma acao que devolve None diz "o Suricata ainda esta rodando"; 0 diz "terminou".
    Depois das acoes, poll() sempre devolve 0. Se o codigo testado nunca parar de
    ler (laco sem fim), o teste falha em vez de travar.
    """

    LIMITE_DE_CONSULTAS = 50

    def __init__(self, *acoes):
        self.acoes = list(acoes)
        self.consultas = 0

    def poll(self):
        self.consultas += 1
        if self.consultas > self.LIMITE_DE_CONSULTAS:
            raise AssertionError("tail_and_publish nao terminou: laco sem fim")
        return self.acoes.pop(0)() if self.acoes else 0


class BaseComPasta(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name)
        self.eve = self.pasta / "eve.json"

    def escrever(self, *eventos):
        texto = "".join(
            (e if isinstance(e, str) else json.dumps(e)) + "\n" for e in eventos
        )
        self.eve.write_text(texto, encoding="utf-8")

    def acrescentar(self, *eventos):
        with self.eve.open("a", encoding="utf-8") as arquivo:
            for e in eventos:
                arquivo.write((e if isinstance(e, str) else json.dumps(e)) + "\n")

    def publicar(self, proc, client=None, **opcoes):
        client = client or RedisFalso()
        saida, erros = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erros):
            total = captura.tail_and_publish(
                eve_path=self.eve,
                client=client,
                stream=opcoes.pop("stream", "ids:flows"),
                maxlen=opcoes.pop("maxlen", None),
                poll_interval=0,
                proc=proc,
                **opcoes,
            )
        return total, client, erros.getvalue()


class TestNormalizacao(unittest.TestCase):
    def test_normalize_proto(self):
        casos = {
            "1": "ICMP",
            "2": "IGMP",
            "6": "TCP",
            "17": "UDP",
            "58": "IPv6-ICMP",
            " tcp ": "TCP",
            "icmp": "ICMP",
            "": "",
            "0": "",
            "0.0": "",
            None: "",
        }
        for entrada, esperado in casos.items():
            with self.subTest(entrada=entrada):
                self.assertEqual(captura.normalize_proto(entrada), esperado)

    def test_nome_ipv6_icmp_vira_maiusculas_comportamento_atual(self):
        # O Suricata escreve "IPv6-ICMP"; so o codigo 58 devolve essa grafia.
        self.assertEqual(captura.normalize_proto("IPv6-ICMP"), "IPV6-ICMP")

    def test_parse_iso_seconds(self):
        esperado = 1755705600.0
        for texto in (
            "2025-08-20T16:00:00.000000+0000",
            "2025-08-20T16:00:00+0000",
            "2025-08-20T16:00:00+00:00",
        ):
            with self.subTest(texto=texto):
                self.assertEqual(captura.parse_iso_seconds(texto), esperado)
        for invalido in (None, "", "x", 5):
            with self.subTest(invalido=invalido):
                self.assertIsNone(captura.parse_iso_seconds(invalido))

    def test_safe_int(self):
        self.assertEqual(captura.safe_int("12"), 12)
        self.assertEqual(captura.safe_int(12.9), 12)
        self.assertEqual(captura.safe_int(True, 7), 7)
        self.assertEqual(captura.safe_int("x", 7), 7)
        self.assertEqual(captura.safe_int(None, 7), 7)


class TestBuildRow(unittest.TestCase):
    def test_colunas_na_ordem_de_fieldnames(self):
        self.assertEqual(list(captura.build_row(evento_flow())), captura.FIELDNAMES)

    def test_calculos_derivados(self):
        linha = captura.build_row(evento_flow())
        self.assertEqual(linha["stime"], "1755705600.000000")
        self.assertEqual(linha["ltime"], "1755705602.000000")
        self.assertEqual(linha["dur"], 2.0)
        self.assertEqual(linha["sload"], 500.0)
        self.assertEqual(linha["dload"], 250.0)
        self.assertEqual(linha["smeansz"], 100.0)
        self.assertEqual(linha["dmeansz"], 100.0)
        self.assertEqual(linha["Label"], "")

    def test_evento_sem_bloco_flow(self):
        evento = evento_flow()
        del evento["flow"]
        linha = captura.build_row(evento)
        self.assertEqual(linha["dur"], 0.0)
        self.assertEqual(linha["stime"], "")
        self.assertEqual(linha["spkts"], 0)

    def test_fim_antes_do_inicio_nao_gera_duracao_negativa(self):
        evento = evento_flow()
        evento["flow"]["end"] = "2025-08-19T16:00:00.000000+0000"
        self.assertEqual(captura.build_row(evento)["dur"], 0.0)

    def test_icmp_sem_portas(self):
        evento = evento_flow(proto="ICMP")
        del evento["src_port"], evento["dest_port"]
        linha = captura.build_row(evento)
        self.assertEqual((linha["src_port"], linha["dst_port"]), (0, 0))
        self.assertEqual(linha["proto"], "ICMP")

    def test_mesmo_ip_e_porta_marca_is_sm_ips_ports(self):
        evento = evento_flow(dest_ip="192.168.56.102", dest_port=40000)
        linha = captura.build_row(evento)
        self.assertEqual(linha["is_sm_ips_ports"], 1)


class TestCoerenciaComOutrosArquivos(unittest.TestCase):
    def test_colunas_publicadas_pertencem_ao_contrato_de_features(self):
        contrato = (RAIZ / "docs/contracts/features_contract_v0.yaml").read_text(
            encoding="utf-8"
        )
        nomes = set(re.findall(r"^- name: (\w+)", contrato, re.MULTILINE))
        faltando = [c for c in captura.FIELDNAMES if c.lower() not in nomes]
        self.assertEqual(faltando, [])

    def test_mesmas_colunas_do_extrator_do_laboratorio(self):
        self.assertEqual(captura.FIELDNAMES, transforma_eve.FIELDNAMES)

    def test_build_row_e_igual_ao_do_script_exceto_a_normalizacao_de_proto(self):
        # capture_stream.py repete a logica de scripts/transforma_eve.py.
        # Este teste avisa se as duas copias comecarem a divergir.
        eventos = [
            evento_flow(),
            evento_flow(proto="UDP", app_proto=None),
            evento_flow(dest_ip="192.168.56.102", dest_port=40000),
        ]
        sem_bloco = evento_flow()
        del sem_bloco["flow"]
        eventos.append(sem_bloco)
        for evento in eventos:
            with self.subTest(evento=evento.get("proto")):
                self.assertEqual(
                    captura.build_row(evento), transforma_eve.build_row(evento)
                )


class TestPublishRow(unittest.TestCase):
    def test_publica_campos_soltos_em_texto_e_so_as_colunas_do_contrato(self):
        client = RedisFalso()
        linha = captura.build_row(evento_flow())
        linha["coluna_extra"] = "nao deve ir"
        identificador = captura.publish_row(client, "ids:flows", linha, None)
        self.assertEqual(identificador, "1-0")
        chamada = client.chamadas[0]
        self.assertEqual(chamada["stream"], "ids:flows")
        self.assertEqual(list(chamada["campos"]), captura.FIELDNAMES)
        self.assertTrue(all(isinstance(v, str) for v in chamada["campos"].values()))
        self.assertNotIn("payload", chamada["campos"])
        self.assertEqual(chamada["campos"]["src_port"], "40000")
        self.assertEqual(chamada["opcoes"], {})

    def test_campo_nulo_vira_texto_vazio(self):
        client = RedisFalso()
        linha = captura.build_row(evento_flow())
        linha["service"] = None
        captura.publish_row(client, "s", linha, None)
        self.assertEqual(client.chamadas[0]["campos"]["service"], "")

    def test_maxlen_aproximado_so_quando_positivo(self):
        client = RedisFalso()
        captura.publish_row(client, "s", captura.build_row(evento_flow()), 500)
        self.assertEqual(
            client.chamadas[0]["opcoes"], {"maxlen": 500, "approximate": True}
        )
        for sem_limite in (None, 0):
            client = RedisFalso()
            captura.publish_row(
                client, "s", captura.build_row(evento_flow()), sem_limite
            )
            self.assertEqual(client.chamadas[0]["opcoes"], {})

    def test_nao_publica_flow_id(self):
        # Hoje o capture nao repassa o flow_id do Suricata; o alerts liga regra e ML
        # pela 5-tupla (ver docs/contracts/alerts_contract_v0.yaml, P12).
        client = RedisFalso()
        captura.publish_row(client, "s", captura.build_row(evento_flow()), None)
        self.assertNotIn("flow_id", client.chamadas[0]["campos"])


class TestBuildSuricataCmd(BaseComPasta):
    def test_modo_pcap(self):
        pcap = self.pasta / "a.pcap"
        pcap.write_bytes(b"x")
        comando = captura.build_suricata_cmd("pcap", pcap, "eth0", self.pasta)
        self.assertEqual(comando, ["suricata", "-r", str(pcap), "-l", str(self.pasta)])

    def test_modo_pcap_com_arquivo_inexistente(self):
        with self.assertRaises(FileNotFoundError):
            captura.build_suricata_cmd(
                "pcap", self.pasta / "x.pcap", "eth0", self.pasta
            )

    def test_modo_ao_vivo_usa_a_interface(self):
        comando = captura.build_suricata_cmd("live", self.pasta, "enp0s3", self.pasta)
        self.assertEqual(comando, ["suricata", "-i", "enp0s3", "-l", str(self.pasta)])

    def test_modo_invalido(self):
        with self.assertRaises(ValueError):
            captura.build_suricata_cmd("outro", self.pasta, "eth0", self.pasta)


class TestTailAndPublish(BaseComPasta):
    def test_publica_so_eventos_flow_e_ignora_ruido(self):
        self.escrever(
            evento_flow(40001),
            {"event_type": "alert", "alert": {}},
            "",
            "{json quebrado",
            "[1, 2]",
            evento_flow(40002),
        )
        total, client, erros = self.publicar(ProcessoFalso())
        self.assertEqual(total, 2)
        portas = [c["campos"]["src_port"] for c in client.chamadas]
        self.assertEqual(portas, ["40001", "40002"])
        self.assertIn("linha 4", erros)

    def test_le_incrementalmente_sem_republicar(self):
        self.escrever(evento_flow(40001))
        proc = ProcessoFalso(lambda: (self.acrescentar(evento_flow(40002)), None)[1])
        total, client, _ = self.publicar(proc)
        portas = [c["campos"]["src_port"] for c in client.chamadas]
        self.assertEqual((total, portas), (2, ["40001", "40002"]))

    def test_aguarda_o_eve_json_aparecer(self):
        def criar():
            self.escrever(evento_flow(40001))

        proc = ProcessoFalso(lambda: (criar(), None)[1])
        total, _, _ = self.publicar(proc)
        self.assertEqual(total, 1)

    def test_arquivo_truncado_volta_ao_inicio(self):
        self.escrever(evento_flow(40001), evento_flow(40002))

        def truncar():
            self.escrever(evento_flow(40003))

        total, client, _ = self.publicar(ProcessoFalso(lambda: (truncar(), None)[1]))
        portas = [c["campos"]["src_port"] for c in client.chamadas]
        self.assertEqual((total, portas), (3, ["40001", "40002", "40003"]))

    def test_respeita_o_stream_e_o_maxlen(self):
        self.escrever(evento_flow())
        _, client, _ = self.publicar(ProcessoFalso(), stream="ids:teste", maxlen=50)
        self.assertEqual(client.chamadas[0]["stream"], "ids:teste")
        self.assertEqual(client.chamadas[0]["opcoes"]["maxlen"], 50)

    def test_snapshot_csv_quando_solicitado(self):
        self.escrever(evento_flow(40001), evento_flow(40002))
        destino = self.pasta / "saida" / "snapshot.csv"
        total, _, _ = self.publicar(ProcessoFalso(), csv_output=destino)
        self.assertEqual(total, 2)
        with destino.open(newline="", encoding="utf-8") as arquivo:
            leitor = csv.DictReader(arquivo)
            linhas = list(leitor)
            self.assertEqual(leitor.fieldnames, captura.FIELDNAMES)
        self.assertEqual([linha["src_port"] for linha in linhas], ["40001", "40002"])

    def test_sem_csv_nenhum_arquivo_e_criado(self):
        self.escrever(evento_flow())
        self.publicar(ProcessoFalso())
        self.assertEqual(list(self.pasta.glob("*.csv")), [])


class TestConnectRedis(unittest.TestCase):
    def test_tenta_de_novo_ate_conseguir(self):
        cliente = mock.MagicMock()
        modulo = mock.MagicMock()
        modulo.Redis.from_url.side_effect = [OSError("a"), OSError("b"), cliente]
        with (
            mock.patch.object(captura, "redis", modulo),
            mock.patch.object(captura.time, "sleep") as dormir,
        ):
            resultado = captura.connect_redis("redis://x:6379/0", retries=5, delay=0.1)
        self.assertIs(resultado, cliente)
        self.assertEqual(dormir.call_count, 2)
        cliente.ping.assert_called_once()
        modulo.Redis.from_url.assert_called_with(
            "redis://x:6379/0", decode_responses=True
        )

    def test_desiste_depois_das_tentativas(self):
        modulo = mock.MagicMock()
        modulo.Redis.from_url.side_effect = OSError("sem rede")
        with (
            mock.patch.object(captura, "redis", modulo),
            mock.patch.object(captura.time, "sleep"),
            self.assertRaisesRegex(RuntimeError, "sem rede"),
        ):
            captura.connect_redis("redis://x:6379/0", retries=3, delay=0)
        self.assertEqual(modulo.Redis.from_url.call_count, 3)


class TestMain(BaseComPasta):
    def executar(self, ambiente, codigo_de_saida=0):
        pcap = self.pasta / "teste.pcap"
        pcap.write_bytes(b"x")
        log = self.pasta / "log"
        log.mkdir()
        (log / "eve.json").write_text("evento antigo\n", encoding="utf-8")
        variaveis = {
            "PCAP_PATH": str(pcap),
            "SURICATA_LOG_DIR": str(log),
            **ambiente,
        }
        processo = mock.MagicMock()
        processo.poll.return_value = 0
        processo.wait.return_value = codigo_de_saida
        processo.stdout = None
        visto = {}

        def tail(**kwargs):
            visto.update(kwargs)
            visto["eve_existia"] = kwargs["eve_path"].exists()
            return 7

        with (
            mock.patch.dict(os.environ, variaveis, clear=True),
            mock.patch.object(captura, "connect_redis", return_value="cliente"),
            mock.patch.object(
                captura.subprocess, "Popen", return_value=processo
            ) as popen,
            mock.patch.object(captura, "tail_and_publish", side_effect=tail),
            mock.patch.object(captura.signal, "signal"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            captura.main()
        return visto, popen, pcap, log

    def test_padroes_seguem_o_contrato_de_streams(self):
        visto, popen, pcap, log = self.executar({})
        self.assertEqual(visto["stream"], "ids:flows")
        self.assertEqual(visto["maxlen"], 10000)
        self.assertEqual(visto["client"], "cliente")
        comando = popen.call_args.args[0]
        self.assertEqual(comando, ["suricata", "-r", str(pcap), "-l", str(log)])

    def test_remove_o_eve_json_antigo_no_modo_pcap(self):
        visto, *_ = self.executar({})
        self.assertFalse(visto["eve_existia"])

    def test_variaveis_de_ambiente_sobrescrevem_os_padroes(self):
        visto, *_ = self.executar(
            {
                "REDIS_STREAM": "ids:outro",
                "REDIS_MAXLEN": "",
                "CSV_OUTPUT": "/tmp/s.csv",
            }
        )
        self.assertEqual(visto["stream"], "ids:outro")
        self.assertIsNone(visto["maxlen"])
        self.assertEqual(visto["csv_output"], Path("/tmp/s.csv"))

    def test_suricata_com_erro_no_modo_pcap_levanta_excecao(self):
        with self.assertRaisesRegex(RuntimeError, "código 2"):
            self.executar({}, codigo_de_saida=2)


if __name__ == "__main__":
    unittest.main()
