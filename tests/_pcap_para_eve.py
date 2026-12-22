"""Estagio SIMULADO do Suricata: transforma um PCAP em eventos no formato do eve.json.

O Suricata de verdade nao roda nos testes (exige a imagem Docker e as regras ET Open
da internet). Para que o PCAP continue sendo a ENTRADA do teste de integracao, este
modulo le o pcap classico (Ethernet + IPv4), agrupa os pacotes em fluxos
bidirecionais e emite:

- um evento `flow` por fluxo, com os campos que o capture consome;
- um evento `alert` por fluxo que casa com duas regras SIMULADAS (sid 9100001 e
  9100002, nomes iniciados por "SIM"), para nao confundir com regras reais.

Para usar o eve.json de uma execucao real do Suricata, defina IDS_EVE (veja
test_integracao_pipeline_real.py).
"""

import json
import random
import struct
from datetime import datetime, timezone

SID_ICMP = 9100001
SID_VARREDURA_SYN = 9100002
MINIMO_DE_PORTAS_PARA_VARREDURA = 20
SERVICOS = {21: "ftp", 80: "http", 8180: "http"}

TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10


def gerar_pcap_pequeno(gerador, destino):
    """Cria um PCAP de ~340 pacotes com as classes do gerador do laboratorio.

    Cenarios (29 fluxos): ping flood (150 requisicoes sem resposta), ping normal,
    varredura SYN de 25 portas, inundacao UDP (120 datagramas sem resposta) e uma
    sessao web normal.
    """
    rng = random.Random(21)
    pcap = gerador.Pcap()
    atacante, alvo, gateway = gerador.ATACANTE, gerador.ALVO, gerador.GATEWAY

    for seq in range(150):  # ping flood: muitos pacotes e nenhuma resposta
        pcap.icmp(atacante, alvo, 8, 0, struct.pack("!HH", 0x0F0F, seq))
        pcap.avancar(0.0005)
    for seq in range(3):  # ping normal para outro host
        pcap.icmp(atacante, gateway, 8, 0, struct.pack("!HH", 0x0A0A, seq))
        pcap.avancar(0.001)
        pcap.icmp(gateway, atacante, 0, 0, struct.pack("!HH", 0x0A0A, seq))
        pcap.avancar(0.001)
    for porta in range(100, 125):  # varredura SYN: portas fechadas respondem RST
        seq = rng.randrange(1 << 32)
        pcap.tcp(atacante, alvo, 45678, porta, seq, 0, TCP_SYN, janela=1024)
        pcap.avancar(0.0003)
        pcap.tcp(alvo, atacante, porta, 45678, 0, seq + 1, TCP_RST | TCP_ACK)
        pcap.avancar(0.0003)
    for _ in range(120):  # inundacao UDP sem resposta
        pcap.udp(atacante, alvo, 50000, 1900, bytes(64))
        pcap.avancar(0.0004)
    trocas = [
        ("c", gerador.requisicao_http("/", "Mozilla/5.0", 80)),
        ("s", gerador.resposta_http("200 OK", b"<html>ok</html>")),
    ]
    gerador.sessao_tcp(pcap, rng, atacante, alvo, 40000, 80, trocas)
    pcap.salvar(destino)
    return destino


def ler_pcap(caminho):
    """Devolve [(timestamp, quadro_ethernet)] de um pcap classico little-endian."""
    dados = caminho.read_bytes()
    magico = struct.unpack("<I", dados[:4])[0]
    if magico != 0xA1B2C3D4:
        raise ValueError("formato de pcap nao suportado (esperado pcap classico)")
    registros, posicao = [], 24
    while posicao < len(dados):
        segundos, micro, incluido, _ = struct.unpack(
            "<IIII", dados[posicao : posicao + 16]
        )
        posicao += 16
        registros.append((segundos + micro / 1e6, dados[posicao : posicao + incluido]))
        posicao += incluido
    return registros


def analisar_quadro(quadro):
    """Extrai (proto, src_ip, src_port, dst_ip, dst_port, flags_tcp) ou None."""
    if len(quadro) < 34 or quadro[12:14] != b"\x08\x00":
        return None
    ihl = (quadro[14] & 0x0F) * 4
    proto = quadro[23]
    src_ip = ".".join(str(b) for b in quadro[26:30])
    dst_ip = ".".join(str(b) for b in quadro[30:34])
    inicio = 14 + ihl
    src_port = dst_port = flags = 0
    if proto in (6, 17) and len(quadro) >= inicio + 8:
        src_port, dst_port = struct.unpack("!HH", quadro[inicio : inicio + 4])
        if proto == 6 and len(quadro) >= inicio + 14:
            flags = quadro[inicio + 13]
    return proto, src_ip, src_port, dst_ip, dst_port, flags


def _iso(epoch):
    momento = datetime.fromtimestamp(epoch, tz=timezone.utc)
    return momento.strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def montar_fluxos(registros):
    """Agrupa os pacotes por fluxo bidirecional, na ordem em que aparecem."""
    fluxos = {}
    for instante, quadro in registros:
        pacote = analisar_quadro(quadro)
        if pacote is None:
            continue
        proto, src_ip, src_port, dst_ip, dst_port, flags = pacote
        ida = (proto, src_ip, src_port, dst_ip, dst_port)
        volta = (proto, dst_ip, dst_port, src_ip, src_port)
        if volta in fluxos:
            fluxo, sentido = fluxos[volta], "toclient"
        else:
            fluxo = fluxos.setdefault(
                ida,
                {
                    "chave": ida,
                    "inicio": instante,
                    "fim": instante,
                    "toserver": [0, 0],
                    "toclient": [0, 0],
                    "flags": 0,
                    "somente_syn": True,
                },
            )
            sentido = "toserver"
        fluxo["fim"] = instante
        fluxo[sentido][0] += 1
        fluxo[sentido][1] += len(quadro)
        fluxo["flags"] |= flags
        if proto == 6 and sentido == "toserver" and flags != TCP_SYN:
            fluxo["somente_syn"] = False
    return list(fluxos.values())


def _evento_flow(identificador, fluxo):
    proto, src_ip, src_port, dst_ip, dst_port = fluxo["chave"]
    fechado = proto == 6 and fluxo["flags"] & (TCP_FIN | TCP_RST)
    evento = {
        "timestamp": _iso(fluxo["fim"]),
        "flow_id": identificador,
        "event_type": "flow",
        "src_ip": src_ip,
        "dest_ip": dst_ip,
        "proto": {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, str(proto)),
        "flow": {
            "pkts_toserver": fluxo["toserver"][0],
            "pkts_toclient": fluxo["toclient"][0],
            "bytes_toserver": fluxo["toserver"][1],
            "bytes_toclient": fluxo["toclient"][1],
            "start": _iso(fluxo["inicio"]),
            "end": _iso(fluxo["fim"]),
            "state": "closed" if fechado else "new",
        },
    }
    if proto in (6, 17):
        evento["src_port"] = src_port
        evento["dest_port"] = dst_port
    if dst_port in SERVICOS:
        evento["app_proto"] = SERVICOS[dst_port]
    return evento


def _evento_alerta(identificador, fluxo, sid, assinatura):
    base = _evento_flow(identificador, fluxo)
    base["timestamp"] = _iso(fluxo["inicio"])
    base["event_type"] = "alert"
    base.pop("flow")
    base["alert"] = {
        "action": "allowed",
        "gid": 1,
        "signature_id": sid,
        "rev": 1,
        "signature": assinatura,
        "category": "Teste simulado",
        "severity": 2,
    }
    return base


def pcap_para_eventos(caminho_pcap):
    fluxos = montar_fluxos(ler_pcap(caminho_pcap))
    origem_com_varredura = {}
    for fluxo in fluxos:
        proto, src_ip = fluxo["chave"][0], fluxo["chave"][1]
        if proto == 6 and fluxo["somente_syn"]:
            origem_com_varredura.setdefault(src_ip, set()).add(fluxo["chave"][4])
    eventos = []
    for indice, fluxo in enumerate(fluxos):
        identificador = 1_000_000 + indice
        eventos.append(_evento_flow(identificador, fluxo))
        proto, src_ip = fluxo["chave"][0], fluxo["chave"][1]
        if proto == 1:
            alerta = (SID_ICMP, "SIM ICMP trafego de ping (regra simulada)")
        elif (
            proto == 6
            and fluxo["somente_syn"]
            and len(origem_com_varredura[src_ip]) >= MINIMO_DE_PORTAS_PARA_VARREDURA
        ):
            alerta = (SID_VARREDURA_SYN, "SIM TCP varredura SYN (regra simulada)")
        else:
            continue
        eventos.append(_evento_alerta(identificador, fluxo, *alerta))
    return eventos


def escrever_eve(caminho_pcap, caminho_eve):
    eventos = pcap_para_eventos(caminho_pcap)
    linhas = [json.dumps(evento) for evento in eventos]
    caminho_eve.write_text("\n".join(linhas) + "\n", encoding="utf-8")
    return eventos
