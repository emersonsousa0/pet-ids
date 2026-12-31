"""Casos de borda do publicador de alertas (IDS 18).

Complementa test_publisher.py: confere o payload contra o contrato
docs/contracts/redis_streams_v1.md e o comportamento com entradas incompletas.
Não precisa de Redis.
"""

import contextlib
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from services.suricata import publisher
from services.suricata.publisher import (
    RedisStreamPublisher,
    process_eve_file,
    transform_alert,
)

# Campos de ids:suricata_alerts, na ordem do contrato.
CAMPOS_CONTRATO = [
    "source",
    "flow_id",
    "timestamp",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "proto",
    "service",
    "signature_id",
    "signature",
    "category",
    "severity",
    "action",
]

TIPOS_CONTRATO = {
    "source": str,
    "flow_id": str,
    "timestamp": str,
    "src_ip": str,
    "src_port": int,
    "dst_ip": str,
    "dst_port": int,
    "proto": str,
    "signature_id": int,
    "signature": str,
    "category": str,
    "severity": int,
    "action": str,
}


def alerta_eve(**extra):
    """Evento alert como o Suricata 8.0.3 grava no eve.json."""
    evento = {
        "timestamp": "2026-12-19T10:00:00.123456+0000",
        "flow_id": 1234567890123456,
        "event_type": "alert",
        "src_ip": "192.168.56.101",
        "src_port": 54321,
        "dest_ip": "192.168.56.102",
        "dest_port": 80,
        "proto": "TCP",
        "app_proto": "http",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": 2001219,
            "rev": 20,
            "signature": "ET SCAN Potential SSH Scan",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    }
    evento.update(extra)
    return evento


class FakeRedisClient:
    def __init__(self):
        self.messages = []

    def xadd(self, name, fields):
        self.messages.append((name, fields))
        return f"{len(self.messages)}-0"


def checar_contrato(teste, payload):
    """Mesmas chaves e ordem do contrato, e tipos de cada campo."""
    teste.assertEqual(list(payload), CAMPOS_CONTRATO)
    for campo, tipo in TIPOS_CONTRATO.items():
        teste.assertIs(type(payload[campo]), tipo, campo)
    teste.assertTrue(payload["service"] is None or isinstance(payload["service"], str))


class TestPayloadContrato(unittest.TestCase):
    def test_payload_completo_segue_contrato(self):
        payload = transform_alert(alerta_eve())

        checar_contrato(self, payload)
        self.assertEqual(
            payload,
            {
                "source": "regra",
                "flow_id": "1234567890123456",
                "timestamp": "2026-12-19T10:00:00.123456+0000",
                "src_ip": "192.168.56.101",
                "src_port": 54321,
                "dst_ip": "192.168.56.102",
                "dst_port": 80,
                "proto": "TCP",
                "service": "http",
                "signature_id": 2001219,
                "signature": "ET SCAN Potential SSH Scan",
                "category": "Attempted Information Leak",
                "severity": 2,
                "action": "allowed",
            },
        )

    def test_flow_id_grande_nao_perde_precisao(self):
        # flow_id do Suricata passa de 2**53; como texto não vira float.
        payload = transform_alert(alerta_eve(flow_id=2163587457384919))
        self.assertEqual(payload["flow_id"], "2163587457384919")

    def test_icmp_sem_portas(self):
        evento = alerta_eve(proto="ICMP", icmp_type=8, icmp_code=0)
        for chave in ("src_port", "dest_port", "app_proto"):
            evento.pop(chave)

        payload = transform_alert(evento)

        checar_contrato(self, payload)
        self.assertEqual(payload["proto"], "ICMP")
        self.assertEqual(payload["src_port"], 0)
        self.assertEqual(payload["dst_port"], 0)
        self.assertIsNone(payload["service"])

    def test_proto_em_minusculas_vira_maiusculas(self):
        self.assertEqual(transform_alert(alerta_eve(proto="udp"))["proto"], "UDP")

    def test_campos_opcionais_ausentes_usam_padrao(self):
        evento = {"event_type": "alert", "alert": {}}

        payload = transform_alert(evento)

        checar_contrato(self, payload)
        self.assertEqual(payload["flow_id"], "")
        self.assertEqual(payload["timestamp"], "")
        self.assertEqual(payload["src_ip"], "")
        self.assertEqual(payload["dst_ip"], "")
        self.assertEqual(payload["proto"], "UNKNOWN")
        self.assertEqual(payload["signature_id"], 0)
        self.assertEqual(payload["severity"], 0)
        self.assertEqual(payload["action"], "allowed")

    def test_alerta_sem_objeto_alert(self):
        evento = alerta_eve()
        evento.pop("alert")
        payload = transform_alert(evento)
        checar_contrato(self, payload)
        self.assertEqual(payload["signature"], "")

    def test_aceita_dst_ip_alem_de_dest_ip(self):
        evento = alerta_eve(dst_ip="10.0.0.9", dst_port=8080)
        evento.pop("dest_ip")
        evento.pop("dest_port")

        payload = transform_alert(evento)

        self.assertEqual(payload["dst_ip"], "10.0.0.9")
        self.assertEqual(payload["dst_port"], 8080)

    def test_acao_blocked_e_mantida(self):
        evento = alerta_eve()
        evento["alert"]["action"] = "blocked"
        self.assertEqual(transform_alert(evento)["action"], "blocked")

    def test_tipos_de_evento_que_nao_sao_alerta(self):
        for tipo in (
            "flow",
            "http",
            "dns",
            "ftp",
            "tls",
            "stats",
            "anomaly",
            "fileinfo",
        ):
            with self.subTest(tipo=tipo):
                self.assertIsNone(transform_alert({"event_type": tipo}))
        self.assertIsNone(transform_alert({}))


class TestPublicacao(unittest.TestCase):
    def setUp(self):
        self.client = FakeRedisClient()
        self.publisher = RedisStreamPublisher(self.client)

    def test_mensagem_tem_so_o_campo_payload_em_json(self):
        self.publisher.publish_event(alerta_eve())

        _, campos = self.client.messages[0]
        self.assertEqual(list(campos), ["payload"])
        self.assertIsInstance(campos["payload"], str)
        checar_contrato(self, json.loads(campos["payload"]))

    def test_texto_nao_ascii_sai_em_utf8(self):
        evento = alerta_eve()
        evento["alert"]["signature"] = "Assinatura de teste: ação suspeita"

        self.publisher.publish_event(evento)

        bruto = self.client.messages[0][1]["payload"]
        self.assertIn("ação", bruto)
        self.assertEqual(
            json.loads(bruto)["signature"], "Assinatura de teste: ação suspeita"
        )

    def test_stream_configuravel(self):
        RedisStreamPublisher(self.client, stream="ids:teste").publish_event(
            alerta_eve()
        )
        self.assertEqual(self.client.messages[0][0], "ids:teste")


class TestArquivoEve(unittest.TestCase):
    def setUp(self):
        self.client = FakeRedisClient()
        self.publisher = RedisStreamPublisher(self.client)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.eve = Path(self.tmp.name) / "eve.json"

    def escrever(self, linhas):
        self.eve.write_text("\n".join(linhas) + "\n", encoding="utf-8")

    def test_linhas_em_branco_nao_contam_e_json_invalido_conta_como_ignorado(self):
        self.escrever(
            [
                json.dumps(alerta_eve()),
                "",
                "   ",
                '{"event_type": "alert", "flow_id": ',  # linha cortada no meio
                "isto nao e json",
                json.dumps({"event_type": "flow"}),
                json.dumps(alerta_eve(flow_id=2)),
            ]
        )

        contagem = process_eve_file(self.eve, self.publisher)

        self.assertEqual(contagem, {"alerts": 2, "ignored": 3})
        self.assertEqual(len(self.client.messages), 2)

    def test_eve_vazio(self):
        self.eve.write_text("", encoding="utf-8")
        self.assertEqual(
            process_eve_file(self.eve, self.publisher), {"alerts": 0, "ignored": 0}
        )
        self.assertEqual(self.client.messages, [])

    def test_um_xadd_por_alerta_mesmo_repetido_no_eve(self):
        # Dois alertas iguais no eve.json viram duas mensagens: não há deduplicação.
        linha = json.dumps(alerta_eve())
        self.escrever([linha, linha])

        self.assertEqual(process_eve_file(self.eve, self.publisher)["alerts"], 2)
        self.assertEqual(len(self.client.messages), 2)

    def test_reprocessar_o_mesmo_eve_publica_de_novo(self):
        self.escrever([json.dumps(alerta_eve()), json.dumps(alerta_eve(flow_id=2))])

        process_eve_file(self.eve, self.publisher)
        process_eve_file(self.eve, self.publisher)

        # Comportamento atual documentado no contrato: o publicador não guarda estado.
        self.assertEqual(len(self.client.messages), 4)
        primeira, segunda = self.client.messages[:2], self.client.messages[2:]
        self.assertEqual(primeira, segunda)

    def test_diretorio_no_lugar_do_arquivo(self):
        with self.assertRaises(FileNotFoundError):
            process_eve_file(Path(self.tmp.name), self.publisher)


class FalhaDeConexao(Exception):
    pass


class TestMain(unittest.TestCase):
    """main() com um módulo redis falso (o redis-py só existe na imagem)."""

    def rodar_main(self, cliente, eve):
        redis_falso = types.ModuleType("redis")
        redis_falso.Redis = mock.Mock()
        redis_falso.Redis.from_url.return_value = cliente
        argv = [
            "publisher.py",
            "--eve-file",
            str(eve),
            "--redis-url",
            "redis://teste:6379/0",
        ]
        # ExitStack em vez de "with (...)" com parênteses: a imagem do Suricata roda Python 3.9.
        with contextlib.ExitStack() as pilha:
            pilha.enter_context(mock.patch.dict(sys.modules, {"redis": redis_falso}))
            pilha.enter_context(mock.patch.object(sys, "argv", argv))
            impressao = pilha.enter_context(mock.patch("builtins.print"))
            publisher.main()
        redis_falso.Redis.from_url.assert_called_once_with(
            "redis://teste:6379/0", decode_responses=True
        )
        return impressao

    def test_main_publica_e_imprime_contagem(self):
        with tempfile.TemporaryDirectory() as tmp:
            eve = Path(tmp) / "eve.json"
            eve.write_text(
                json.dumps(alerta_eve())
                + "\n"
                + json.dumps({"event_type": "stats"})
                + "\n",
                encoding="utf-8",
            )
            cliente = FakeRedisClient()
            cliente.ping = mock.Mock(return_value=True)

            impressao = self.rodar_main(cliente, eve)

        cliente.ping.assert_called_once()
        self.assertEqual(len(cliente.messages), 1)
        self.assertEqual(cliente.messages[0][0], publisher.ALERTS_STREAM)
        self.assertEqual(
            json.loads(impressao.call_args.args[0]), {"alerts": 1, "ignored": 1}
        )

    def test_main_redis_fora_falha_antes_de_publicar(self):
        # O ids-suricata trata o código de saída diferente de zero e mantém a saída local.
        cliente = FakeRedisClient()
        cliente.ping = mock.Mock(side_effect=FalhaDeConexao("Connection refused"))

        with tempfile.TemporaryDirectory() as tmp:
            eve = Path(tmp) / "eve.json"
            eve.write_text(json.dumps(alerta_eve()) + "\n", encoding="utf-8")
            with self.assertRaises(FalhaDeConexao):
                self.rodar_main(cliente, eve)

        self.assertEqual(cliente.messages, [])


if __name__ == "__main__":
    unittest.main()
