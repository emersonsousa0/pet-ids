"""Teste de integração do publicador com um Redis de verdade (IDS 18).

Roda só quando REDIS_URL está definida e o redis-py está instalado; caso contrário
os testes são pulados. Cada teste usa um stream próprio (ids:teste:...) e apaga o
stream no fim, para não sujar ids:suricata_alerts.

Eve usado: IDS18_EVE, se definido; senão o eve.json do PCAP sintético no perfil
laboratorio (data/suricata/sintetico_pareto-laboratorio/), se existir; senão um eve
pequeno gerado no próprio teste.

Execução (Redis do docker compose, imagem do Suricata):
    make suricata-test
"""

import importlib
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path

from services.suricata.publisher import RedisStreamPublisher, process_eve_file
from services.suricata.test_publisher_bordas import (
    CAMPOS_CONTRATO,
    alerta_eve,
    checar_contrato,
)

try:
    import redis
except ImportError:  # fora da imagem do Suricata
    redis = None

REDIS_URL = os.getenv("REDIS_URL", "")
RAIZ = Path(__file__).resolve().parents[2]
EVE_SINTETICO = RAIZ / "data/suricata/sintetico_pareto-laboratorio/eve.json"


def modelo_ids20():
    """SuricataAlert da IDS 20 e, se não der para importar, o motivo.

    Precisa de services/alerts na árvore, do pydantic e de Python 3.11+ (a IDS 20 usa
    datetime.UTC); na imagem do Suricata (Python 3.9) o teste é pulado.
    """
    try:
        modulo = importlib.import_module("services.alerts.alerts_service.models")
    except ImportError as erro:
        return None, f"modelo da IDS 20 indisponível: {erro}"
    return modulo.SuricataAlert, ""


def contar_alertas(eve):
    total = 0
    with eve.open(encoding="utf-8") as arquivo:
        for linha in arquivo:
            try:
                total += json.loads(linha).get("event_type") == "alert"
            except (json.JSONDecodeError, AttributeError):
                pass
    return total


@unittest.skipUnless(
    redis is not None and REDIS_URL, "precisa de REDIS_URL e do redis-py"
)
class TestIntegracaoRedis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cliente = redis.Redis.from_url(REDIS_URL, decode_responses=True)
        cls.cliente.ping()

        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        if os.getenv("IDS18_EVE"):
            cls.eve = Path(os.environ["IDS18_EVE"])
        elif EVE_SINTETICO.is_file():
            cls.eve = EVE_SINTETICO
        else:
            cls.eve = Path(cls.tmp.name) / "eve.json"
            icmp = alerta_eve(flow_id=3, proto="ICMP")
            for chave in ("src_port", "dest_port", "app_proto"):
                icmp.pop(chave)
            eventos = [
                alerta_eve(flow_id=1),
                alerta_eve(flow_id=2, app_proto=None),
                icmp,
                {"event_type": "flow", "flow_id": 1},
                {"event_type": "stats"},
            ]
            cls.eve.write_text(
                "".join(json.dumps(e) + "\n" for e in eventos), encoding="utf-8"
            )
        cls.esperado = contar_alertas(cls.eve)

    def setUp(self):
        self.stream = f"ids:teste:suricata_alerts:{uuid.uuid4().hex}"
        self.addCleanup(self.cliente.delete, self.stream)
        self.publisher = RedisStreamPublisher(self.cliente, stream=self.stream)

    def mensagens(self):
        return self.cliente.xrange(self.stream)

    def test_cada_alerta_do_eve_vira_uma_mensagem(self):
        contagem = process_eve_file(self.eve, self.publisher)

        self.assertGreater(self.esperado, 0, f"{self.eve} não tem alertas")
        self.assertEqual(contagem["alerts"], self.esperado)
        self.assertEqual(self.cliente.xlen(self.stream), self.esperado)

    def test_mensagens_seguem_o_contrato(self):
        process_eve_file(self.eve, self.publisher)

        for id_mensagem, campos in self.mensagens():
            with self.subTest(id=id_mensagem):
                self.assertEqual(list(campos), ["payload"])
                checar_contrato(self, json.loads(campos["payload"]))

    def test_mensagens_aceitas_pelo_servico_alerts(self):
        SuricataAlert, motivo = modelo_ids20()
        if SuricataAlert is None:
            self.skipTest(motivo)

        process_eve_file(self.eve, self.publisher)

        # Mesmo caminho do consumidor da IDS 20: json.loads + model_validate.
        for id_mensagem, campos in self.mensagens():
            with self.subTest(id=id_mensagem):
                SuricataAlert.model_validate(json.loads(campos["payload"]))

    def test_reprocessar_duplica_as_mensagens(self):
        process_eve_file(self.eve, self.publisher)
        process_eve_file(self.eve, self.publisher)

        mensagens = self.mensagens()
        self.assertEqual(len(mensagens), 2 * self.esperado)
        ids = [id_mensagem for id_mensagem, _ in mensagens]
        self.assertEqual(len(set(ids)), len(ids))
        payloads = [campos["payload"] for _, campos in mensagens]
        self.assertEqual(payloads[: self.esperado], payloads[self.esperado :])

    def test_ordem_do_eve_e_mantida(self):
        process_eve_file(self.eve, self.publisher)

        no_eve = []
        with self.eve.open(encoding="utf-8") as arquivo:
            for linha in arquivo:
                try:
                    evento = json.loads(linha)
                except json.JSONDecodeError:
                    continue
                if evento.get("event_type") == "alert":
                    no_eve.append(str(evento.get("flow_id") or ""))
        no_stream = [json.loads(c["payload"])["flow_id"] for _, c in self.mensagens()]
        self.assertEqual(no_stream, no_eve)

    def test_redis_inacessivel_gera_erro_de_conexao(self):
        # Porta 1 sem serviço: é o erro que main() recebe no ping().
        fora = redis.Redis.from_url("redis://127.0.0.1:1/0", socket_connect_timeout=1)
        with self.assertRaises(redis.exceptions.ConnectionError):
            fora.ping()


class TestContratoDocumentado(unittest.TestCase):
    """O exemplo do contrato em docs/ tem os mesmos campos testados aqui."""

    def test_exemplo_do_contrato(self):
        contrato = RAIZ / "docs/contracts/redis_streams_v1.md"
        if not contrato.is_file():
            self.skipTest("contrato não encontrado")
        texto = contrato.read_text(encoding="utf-8")
        secao = texto.split("### 2. `ids:suricata_alerts`", 1)[1]
        exemplo = secao.split("```json", 1)[1].split("```", 1)[0]
        self.assertEqual(list(json.loads(exemplo)), CAMPOS_CONTRATO)


if __name__ == "__main__":
    unittest.main()
