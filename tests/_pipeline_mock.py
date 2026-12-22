"""Pipeline simulado: PCAP, captura, Redis Streams, inferencia, alertas e banco.

Este modulo e o MOCK do teste de integracao (IDS 21). Ele existe porque os
servicos reais (capture, inference, alerts) ainda nao estao na main.

O que e REAL aqui (reaproveita o que ja esta no repositorio):
- scripts/transforma_eve.py: a captura falsa monta as features com build_row;
- a migracao 001_initial_schema.sql: o banco falso le dela os valores aceitos
  em alerts.source e reproduz a FK de alerts.flow_id.

O que e FALSO (substitui codigo que ainda nao existe):
- Redis Streams, banco, modelo de ML, validacao de entrada e o servico de alertas.

PREMISSAS (nada disso esta definido no repositorio; ajustar quando os servicos
chegarem):
- os nomes dos streams abaixo;
- o alerta de regra chega ao stream com source="regra" (criterio do SCRUM-31),
  mas o banco so aceita "suricata" ou "ml" (migracao do SCRUM-32); o servico de
  alertas faz a traducao em MAPA_ORIGEM;
- quem grava os fluxos no banco e o servico de alertas.
"""

import json

from _carregar import carregar_modulo, valores_permitidos_source

transforma_eve = carregar_modulo("scripts/transforma_eve.py", "transforma_eve")

STREAM_FLUXOS = "ids:fluxos"
STREAM_REGRAS = "ids:alertas_regra"
STREAM_ML = "ids:classificacoes_ml"

MAPA_ORIGEM = {"regra": "suricata", "ml": "ml"}

COLUNAS_NUMERICAS = (
    "src_port",
    "dst_port",
    "dur",
    "sbytes",
    "dbytes",
    "spkts",
    "dpkts",
    "sload",
    "dload",
    "smeansz",
    "dmeansz",
)


def evento_flow(flow_id, proto, porta, pacotes_origem, pacotes_destino, segundos):
    return {
        "timestamp": "2025-08-20T16:00:05.000000+0000",
        "event_type": "flow",
        "flow_id": flow_id,
        "src_ip": "192.168.56.102",
        "src_port": 40000 + flow_id % 1000,
        "dest_ip": "192.168.56.101",
        "dest_port": porta,
        "proto": proto,
        "flow": {
            "pkts_toserver": pacotes_origem,
            "pkts_toclient": pacotes_destino,
            "bytes_toserver": pacotes_origem * 60,
            "bytes_toclient": pacotes_destino * 60,
            "start": "2025-08-20T16:00:00.000000+0000",
            "end": f"2025-08-20T16:00:{segundos:02d}.000000+0000",
            "state": "closed",
        },
    }


def evento_alerta(flow_id, sid, assinatura, severidade):
    return {
        "timestamp": "2025-08-20T16:00:06.000000+0000",
        "event_type": "alert",
        "flow_id": flow_id,
        "alert": {
            "signature_id": sid,
            "signature": assinatura,
            "category": "Teste",
            "severity": severidade,
        },
    }


# Fluxos 1001 e 1003 parecem ataque (muitos pacotes, nenhuma resposta);
# o 1002 e trafego web normal. O alerta de regra 9999 aponta para fluxo desconhecido.
EVENTOS_EVE = [
    evento_flow(1001, "ICMP", 0, 3000, 0, 3),
    evento_flow(1002, "TCP", 80, 10, 8, 2),
    evento_flow(1003, "TCP", 53, 5000, 0, 1),
    evento_alerta(1001, 2100366, "GPL ICMP_INFO PING *NIX", 3),
    evento_alerta(1003, 2100255, "GPL DNS flood", 2),
    evento_alerta(9999, 2009582, "ET SCAN Nmap", 2),
]


def escrever_eve(caminho, eventos=None):
    linhas = [json.dumps(e) for e in (eventos or EVENTOS_EVE)]
    caminho.write_text("\n".join(linhas) + "\n", encoding="utf-8")
    return caminho


class RedisStreamsFalso:
    """So guarda texto, como o Redis de verdade: tudo vira str ao entrar."""

    def __init__(self):
        self._streams = {}

    def xadd(self, stream, campos):
        entradas = self._streams.setdefault(stream, [])
        identificador = f"{len(entradas) + 1}-0"
        entradas.append((identificador, {k: str(v) for k, v in campos.items()}))
        return identificador

    def xrange(self, stream):
        return list(self._streams.get(stream, []))


class BancoFalso:
    """Reproduz as restricoes da migracao que importam para o teste."""

    def __init__(self):
        self.flows = {}
        self.alerts = []
        self._origens = valores_permitidos_source()

    def inserir_fluxo(self, dados):
        identificador = len(self.flows) + 1
        self.flows[identificador] = dict(dados)
        return identificador

    def inserir_alerta(self, *, flow_id, source, signature, severity, metadata):
        if source not in self._origens:
            raise ValueError(f"viola CHECK de alerts.source: {source!r}")
        if flow_id is not None and flow_id not in self.flows:
            raise ValueError(f"viola a FK alerts.flow_id: {flow_id}")
        self.alerts.append(
            {
                "flow_id": flow_id,
                "source": source,
                "signature": signature,
                "severity": severity,
                "metadata": dict(metadata),
            }
        )


class ModeloFalso:
    """Sem ML de verdade: suspeita de fluxo com muitos pacotes e sem resposta."""

    def __init__(self, versao="falso-1"):
        self.versao = versao

    def prever(self, features):
        suspeito = features["spkts"] >= 100 and features["dpkts"] == 0
        return 0.95 if suspeito else 0.05


class CapturaFalsa:
    """Le o eve.json (no lugar do Suricata sobre o PCAP) e publica nos streams."""

    def __init__(self, redis):
        self.redis = redis

    def processar(self, caminho_eve):
        for linha in caminho_eve.read_text(encoding="utf-8").splitlines():
            evento = json.loads(linha)
            if evento["event_type"] == "flow":
                campos = transforma_eve.build_row(evento)
                self.redis.xadd(
                    STREAM_FLUXOS, {"flow_id_eve": evento["flow_id"], **campos}
                )
            elif evento["event_type"] == "alert":
                dados = evento["alert"]
                self.redis.xadd(
                    STREAM_REGRAS,
                    {
                        "source": "regra",
                        "flow_id_eve": evento["flow_id"],
                        "signature_id": dados["signature_id"],
                        "signature": dados["signature"],
                        "severity": dados["severity"],
                    },
                )


def validar_fluxo(campos):
    """Imita a validacao Pydantic: devolve None se valido, ou o motivo."""
    if not campos.get("src_ip") or not campos.get("dst_ip"):
        return "ip ausente"
    for coluna in COLUNAS_NUMERICAS:
        try:
            if float(campos[coluna]) < 0:
                return f"{coluna} negativo"
        except (KeyError, ValueError):
            return f"{coluna} ausente ou nao numerico"
    return None


class InferenciaFalsa:
    def __init__(self, redis, modelo):
        self.redis = redis
        self.modelo = modelo
        self.rejeitados = []

    def processar(self):
        for identificador, campos in self.redis.xrange(STREAM_FLUXOS):
            motivo = validar_fluxo(campos)
            if motivo is not None:
                self.rejeitados.append({"id": identificador, "motivo": motivo})
                continue
            features = {c: float(campos[c]) for c in COLUNAS_NUMERICAS}
            self.redis.xadd(
                STREAM_ML,
                {
                    "source": "ml",
                    "flow_id_eve": campos["flow_id_eve"],
                    "score": self.modelo.prever(features),
                    "modelo_versao": self.modelo.versao,
                },
            )


class AlertasFalso:
    def __init__(self, redis, banco, limiar=0.5):
        self.redis = redis
        self.banco = banco
        self.limiar = limiar
        self._ids_banco = {}

    def _garantir_fluxo(self, flow_id_eve):
        if flow_id_eve in self._ids_banco:
            return self._ids_banco[flow_id_eve]
        for _, campos in self.redis.xrange(STREAM_FLUXOS):
            if campos["flow_id_eve"] == flow_id_eve:
                self._ids_banco[flow_id_eve] = self.banco.inserir_fluxo(
                    {
                        "src_ip": campos["src_ip"],
                        "src_port": int(campos["src_port"]),
                        "dst_ip": campos["dst_ip"],
                        "dst_port": int(campos["dst_port"]),
                        "protocol": campos["proto"],
                    }
                )
                return self._ids_banco[flow_id_eve]
        return None

    def processar(self):
        for _, msg in self.redis.xrange(STREAM_REGRAS):
            self.banco.inserir_alerta(
                flow_id=self._garantir_fluxo(msg["flow_id_eve"]),
                source=MAPA_ORIGEM[msg["source"]],
                signature=msg["signature"],
                severity=msg["severity"],
                metadata={"signature_id": int(msg["signature_id"])},
            )
        for _, msg in self.redis.xrange(STREAM_ML):
            flow_id = self._garantir_fluxo(msg["flow_id_eve"])
            score = float(msg["score"])
            if score < self.limiar:
                continue
            self.banco.inserir_alerta(
                flow_id=flow_id,
                source=MAPA_ORIGEM[msg["source"]],
                signature="ml:fluxo anomalo",
                severity=None,
                metadata={
                    "score": score,
                    "limiar": self.limiar,
                    "modelo_versao": msg["modelo_versao"],
                },
            )


def executar_pipeline(caminho_eve, limiar=0.5, extras_no_stream=None):
    """Roda os quatro estagios em ordem e devolve (redis, banco, inferencia)."""
    redis, banco = RedisStreamsFalso(), BancoFalso()
    CapturaFalsa(redis).processar(caminho_eve)
    for campos in extras_no_stream or []:
        redis.xadd(STREAM_FLUXOS, campos)
    inferencia = InferenciaFalsa(redis, ModeloFalso())
    inferencia.processar()
    AlertasFalso(redis, banco, limiar).processar()
    return redis, banco, inferencia
