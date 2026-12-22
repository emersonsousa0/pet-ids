"""Testes do servico de inferencia (IDS 17): services/inference.

Complementam services/inference/test_inference.py (um fluxo valido e um invalido)
com a validacao do schema, a extracao de score, a leitura em lote e a recuperacao
de mensagens pendentes. Precisam do pydantic; sem ele, sao pulados.
"""

import importlib
import json
import unittest

from _carregar import garantir_redis, tem_modulo

garantir_redis()
TEM_PYDANTIC = tem_modulo("pydantic")
MOTIVO = "instale o pydantic (services/alerts/requirements-dev.txt)"
if TEM_PYDANTIC:
    from pydantic import ValidationError

    captura = importlib.import_module("services.capture.capture_stream")
    schema = importlib.import_module("services.inference.schema")
    predictor = importlib.import_module("services.inference.predictor")


def campos_do_capture(**ajustes):
    """Um fluxo como o capture o publica no Redis: campos soltos, tudo texto."""
    evento = {
        "event_type": "flow",
        "src_ip": "192.168.56.102",
        "src_port": 40000,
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
    campos = {k: str(v) for k, v in captura.build_row(evento).items()}
    campos.update(ajustes)
    return campos


class ModeloComProba:
    def __init__(self, probabilidade):
        self.probabilidade = probabilidade
        self.recebido = None

    def predict_proba(self, linhas):
        self.recebido = linhas
        return [[1 - self.probabilidade, self.probabilidade] for _ in linhas]


class ModeloSoComPredict:
    def __init__(self, saida):
        self.saida = saida

    def predict(self, linhas):
        return [self.saida for _ in linhas]


class RedisDeStreams:
    def __init__(self, entradas=None, pendentes=None, erro_no_grupo=None):
        self.entradas = list(entradas or [])
        self.pendentes = list(pendentes or [])
        self.erro_no_grupo = erro_no_grupo
        self.grupos, self.publicadas, self.confirmadas = [], [], []

    def xgroup_create(self, name, groupname, id="0", mkstream=False):
        self.grupos.append((name, groupname, id, mkstream))
        if self.erro_no_grupo:
            raise self.erro_no_grupo

    def xreadgroup(self, groupname, consumername, streams, count=None, block=None):
        if not self.entradas:
            return []
        lote = list(self.entradas)
        self.entradas.clear()
        return [(nome, lote) for nome in streams]

    def xack(self, name, groupname, *ids):
        self.confirmadas.append((name, groupname, ids))
        return len(ids)

    def xadd(self, name, fields):
        self.publicadas.append((name, fields))
        return f"{len(self.publicadas)}-0"

    def xautoclaim(self, name, groupname, consumername, min_idle_time, **opcoes):
        lote = list(self.pendentes)
        self.pendentes.clear()
        return ("0-0", lote)


class RedisSemAutoclaim(RedisDeStreams):
    xautoclaim = None


def trabalhador(client, modelo=None, **opcoes):
    return predictor.InferenceWorker(
        client, modelo or ModeloComProba(0.9), model_name="rf", **opcoes
    )


@unittest.skipUnless(TEM_PYDANTIC, MOTIVO)
class TestParseStreamFields(unittest.TestCase):
    def test_campos_soltos_voltam_como_estao(self):
        entrada = {"src_ip": "1.1.1.1"}
        saida = schema.parse_stream_fields(entrada)
        self.assertEqual(saida, entrada)
        self.assertIsNot(saida, entrada)

    def test_campo_payload_com_json(self):
        saida = schema.parse_stream_fields({"payload": '{"src_ip": "1.1.1.1"}'})
        self.assertEqual(saida, {"src_ip": "1.1.1.1"})

    def test_payload_que_nao_e_objeto_e_erro(self):
        with self.assertRaises(ValueError):
            schema.parse_stream_fields({"payload": "[1, 2]"})

    def test_payload_com_json_quebrado_e_erro(self):
        with self.assertRaises(ValueError):
            schema.parse_stream_fields({"payload": "isto nao e json"})


@unittest.skipUnless(TEM_PYDANTIC, MOTIVO)
class TestFlowRecord(unittest.TestCase):
    def test_aceita_o_fluxo_como_o_capture_publica(self):
        fluxo = schema.FlowRecord.model_validate(campos_do_capture())
        self.assertEqual(fluxo.src_ip, "192.168.56.102")
        self.assertEqual((fluxo.src_port, fluxo.dst_port), (40000, 80))
        self.assertEqual(fluxo.proto, "TCP")
        self.assertEqual(fluxo.dur, 2.0)
        self.assertEqual(fluxo.sbytes, 1000)
        self.assertEqual(fluxo.stime, 1755705600.0)
        self.assertEqual(fluxo.flow_id, "")

    def test_state_e_service_vazios_viram_unknown(self):
        fluxo = schema.FlowRecord.model_validate(
            campos_do_capture(state="", service="")
        )
        self.assertEqual((fluxo.state, fluxo.service), ("unknown", "unknown"))

    def test_proto_vazio_vira_unknown(self):
        fluxo = schema.FlowRecord.model_validate(campos_do_capture(proto=""))
        self.assertEqual(fluxo.proto, "unknown")

    def test_coluna_label_do_capture_e_ignorada(self):
        fluxo = schema.FlowRecord.model_validate(campos_do_capture(Label="ataque"))
        self.assertNotIn("Label", fluxo.to_feature_dict())

    def test_rejeita_valores_fora_do_contrato(self):
        invalidos = {
            "porta acima de 65535": {"dst_port": "70000"},
            "porta negativa": {"src_port": "-1"},
            "bytes negativos": {"sbytes": "-5"},
            "duracao negativa": {"dur": "-0.1"},
            "ip vazio": {"src_ip": ""},
            "is_sm_ips_ports fora de 0/1": {"is_sm_ips_ports": "2"},
            "numero que nao e numero": {"spkts": "muitos"},
        }
        for nome, ajuste in invalidos.items():
            with self.subTest(nome):
                with self.assertRaises(ValidationError):
                    schema.FlowRecord.model_validate(campos_do_capture(**ajuste))

    def test_rejeita_campo_obrigatorio_ausente(self):
        campos = campos_do_capture()
        del campos["dst_ip"]
        with self.assertRaises(ValidationError):
            schema.FlowRecord.model_validate(campos)

    def test_fluxo_sem_timestamps_e_rejeitado(self):
        # Quando o eve.json nao traz start/end, o capture publica stime e ltime
        # vazios e a validacao da inferencia os recusa (o fluxo vai para o invalido).
        with self.assertRaises(ValidationError):
            schema.FlowRecord.model_validate(campos_do_capture(stime="", ltime=""))

    def test_features_do_modelo_sao_so_as_13_colunas(self):
        fluxo = schema.FlowRecord.model_validate(campos_do_capture())
        features = fluxo.to_feature_dict()
        self.assertEqual(
            list(features),
            [
                "proto",
                "state",
                "service",
                "dur",
                "sbytes",
                "dbytes",
                "spkts",
                "dpkts",
                "sload",
                "dload",
                "smeansz",
                "dmeansz",
                "is_sm_ips_ports",
            ],
        )


@unittest.skipUnless(TEM_PYDANTIC, MOTIVO)
class TestScoreEVersaoDoModelo(unittest.TestCase):
    def test_predict_proba_usa_a_probabilidade_da_classe_ataque(self):
        casos = [(0.8, 1), (0.3, 0), (0.5, 1)]
        for probabilidade, classe in casos:
            with self.subTest(probabilidade=probabilidade):
                prev, score = predictor._extract_prediction_and_score(
                    ModeloComProba(probabilidade), {"dur": 1.0}
                )
                self.assertEqual(prev, classe)
                self.assertAlmostEqual(score, probabilidade)

    def test_modelo_so_com_predict_inteiro(self):
        self.assertEqual(
            predictor._extract_prediction_and_score(ModeloSoComPredict(1), {}),
            (1, 1.0),
        )
        self.assertEqual(
            predictor._extract_prediction_and_score(ModeloSoComPredict(0), {}),
            (0, 0.0),
        )

    def test_modelo_so_com_predict_que_devolve_classe_e_score(self):
        prev, score = predictor._extract_prediction_and_score(
            ModeloSoComPredict([1, 0.9]), {}
        )
        self.assertEqual((prev, score), (1, 0.9))

    def test_predict_proba_dentro_do_wrapper_do_mlflow(self):
        sklearn_model = ModeloComProba(0.7)
        impl = type("Impl", (), {"sklearn_model": sklearn_model})()
        embrulho = type("Embrulho", (), {"_model_impl": impl})()
        prev, score = predictor._extract_prediction_and_score(embrulho, {"dur": 1.0})
        self.assertEqual((prev, round(score, 2)), (1, 0.7))

    def test_resolve_model_version_prefere_model_version_depois_version_e_run_id(self):
        def modelo(**metadados):
            return type("M", (), {"metadata": type("Meta", (), metadados)()})()

        self.assertEqual(
            predictor.resolve_model_version(
                modelo(model_version="7", version="6", run_id="r"), "1"
            ),
            "7",
        )
        self.assertEqual(
            predictor.resolve_model_version(modelo(version="6", run_id="r"), "1"), "6"
        )
        self.assertEqual(predictor.resolve_model_version(modelo(run_id="r"), "1"), "r")
        self.assertEqual(predictor.resolve_model_version(modelo(), "1"), "1")
        self.assertEqual(predictor.resolve_model_version(object(), "1"), "1")


@unittest.skipUnless(TEM_PYDANTIC, MOTIVO)
class TestProcessMessage(unittest.TestCase):
    def test_fluxo_valido_publica_a_classificacao_e_confirma(self):
        client = RedisDeStreams()
        resultado = trabalhador(client, model_version="3").process_message(
            "5-0", campos_do_capture()
        )
        self.assertEqual(resultado.prediction, 1)
        nome, campos = client.publicadas[0]
        self.assertEqual(nome, predictor.PREDICTIONS_STREAM)
        self.assertEqual(list(campos), ["payload"])
        publicado = json.loads(campos["payload"])
        self.assertEqual(
            set(publicado),
            {
                "flow_id",
                "src_ip",
                "src_port",
                "dst_ip",
                "dst_port",
                "proto",
                "prediction",
                "score",
                "model_name",
                "model_version",
            },
        )
        self.assertEqual(publicado["score"], 0.9)
        self.assertEqual(publicado["model_name"], "rf")
        self.assertEqual(publicado["model_version"], "3")
        self.assertEqual(
            client.confirmadas,
            [(predictor.FLOWS_STREAM, predictor.CONSUMER_GROUP, ("5-0",))],
        )

    def test_modelo_recebe_so_as_features(self):
        modelo = ModeloComProba(0.1)
        trabalhador(RedisDeStreams(), modelo).process_message(
            "1-0", campos_do_capture()
        )
        self.assertEqual(len(modelo.recebido), 1)
        self.assertEqual(len(modelo.recebido[0]), 13)
        self.assertNotIn("src_ip", modelo.recebido[0])

    def test_aceita_o_fluxo_dentro_de_payload_json(self):
        client = RedisDeStreams()
        corpo = json.dumps(
            {k: v for k, v in campos_do_capture().items() if k != "Label"}
        )
        resultado = trabalhador(client).process_message("1-0", {"payload": corpo})
        self.assertIsNotNone(resultado)

    def test_fluxo_invalido_vai_para_o_stream_de_invalidos_e_e_confirmado(self):
        client = RedisDeStreams()
        campos = campos_do_capture(dst_port="70000")
        resultado = trabalhador(client).process_message("9-0", campos)
        self.assertIsNone(resultado)
        nome, publicado = client.publicadas[0]
        self.assertEqual(nome, predictor.INVALID_STREAM)
        registro = json.loads(publicado["payload"])
        self.assertEqual(registro["message_id"], "9-0")
        self.assertIn("dst_port", registro["error"])
        self.assertEqual(registro["raw_fields"]["dst_port"], "70000")
        self.assertEqual(len(client.confirmadas), 1)
        self.assertEqual([n for n, _ in client.publicadas], [predictor.INVALID_STREAM])

    def test_payload_com_json_quebrado_tambem_e_rejeitado(self):
        client = RedisDeStreams()
        resultado = trabalhador(client).process_message("2-0", {"payload": "quebrado"})
        self.assertIsNone(resultado)
        self.assertEqual(client.publicadas[0][0], predictor.INVALID_STREAM)

    def test_nomes_de_streams_podem_ser_trocados(self):
        client = RedisDeStreams()
        trabalhador(
            client, predictions_stream="p", invalid_stream="i", flows_stream="f"
        ).process_message("1-0", campos_do_capture())
        self.assertEqual(client.publicadas[0][0], "p")
        self.assertEqual(client.confirmadas[0][0], "f")


@unittest.skipUnless(TEM_PYDANTIC, MOTIVO)
class TestRunOnceEPendentes(unittest.TestCase):
    def test_contagem_de_classificados_e_rejeitados(self):
        entradas = [
            ("1-0", campos_do_capture()),
            ("2-0", campos_do_capture(src_ip="")),
            ("3-0", campos_do_capture()),
        ]
        client = RedisDeStreams(entradas=entradas)
        estatisticas = trabalhador(client).run_once(block_ms=1)
        self.assertEqual(estatisticas, {"classified": 2, "rejected": 1})
        self.assertEqual(len(client.confirmadas), 3)

    def test_stream_vazio_nao_faz_nada(self):
        client = RedisDeStreams()
        self.assertEqual(
            trabalhador(client).run_once(block_ms=1), {"classified": 0, "rejected": 0}
        )
        self.assertEqual(client.publicadas, [])

    def test_recupera_mensagens_pendentes_de_outro_consumidor(self):
        client = RedisDeStreams(pendentes=[("7-0", campos_do_capture())])
        estatisticas = trabalhador(client).reclaim_pending()
        self.assertEqual(estatisticas, {"classified": 1, "rejected": 0})
        self.assertEqual(client.confirmadas[0][2], ("7-0",))

    def test_cliente_sem_xautoclaim_nao_quebra(self):
        client = RedisSemAutoclaim()
        self.assertEqual(
            trabalhador(client).reclaim_pending(), {"classified": 0, "rejected": 0}
        )

    def test_ensure_group_cria_o_grupo_do_inicio_do_stream(self):
        client = RedisDeStreams()
        trabalhador(client).ensure_group()
        self.assertEqual(
            client.grupos,
            [(predictor.FLOWS_STREAM, predictor.CONSUMER_GROUP, "0", True)],
        )

    def test_ensure_group_ignora_grupo_ja_existente(self):
        client = RedisDeStreams(erro_no_grupo=Exception("BUSYGROUP ja existe"))
        trabalhador(client).ensure_group()

    def test_ensure_group_propaga_outros_erros(self):
        client = RedisDeStreams(erro_no_grupo=Exception("conexao recusada"))
        with self.assertRaises(Exception) as contexto:
            trabalhador(client).ensure_group()
        self.assertIn("conexao recusada", str(contexto.exception))


if __name__ == "__main__":
    unittest.main()
