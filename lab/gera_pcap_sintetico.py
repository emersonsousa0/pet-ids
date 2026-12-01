"""Gera um PCAP sintetico com os cenarios do ranking 80/20 (IDS 6) para a IDS 14.

O script NAO envia pacotes pela rede: ele so escreve um arquivo .pcap. Os pacotes
imitam o padrao das ferramentas do laboratorio (nmap, hping3, ping, nikto, sqlmap,
hydra) na rede Host-Only 192.168.56.0/24 descrita no artigo do grupo.

Cada cenario corresponde a uma categoria inferida da analise de Pareto (IDS 6),
que classifica pelo par protocolo + porta de destino. Por isso a varredura de
portas pula 21, 53, 80, 8009 e 8180: essas portas pertencem a outras categorias
e misturariam a atribuicao dos alertas.

Usa apenas a biblioteca padrao (roda no contêiner do Suricata, Python 3.9).
O resultado e deterministico: a mesma versao do script gera o mesmo arquivo.

Uso:
    python3 lab/gera_pcap_sintetico.py data/pcap/sintetico_pareto.pcap
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import socket
import struct
from pathlib import Path

ATACANTE = "192.168.56.102"  # Kali
ALVO = "192.168.56.101"  # Metasploitable
GATEWAY = "192.168.56.1"
MAC_ATACANTE = bytes.fromhex("080027aa0102")
MAC_ALVO = bytes.fromhex("080027bb0101")
MAC_GATEWAY = bytes.fromhex("0a0027000001")
MAC_MULTICAST_IGMP = bytes.fromhex("01005e000016")

# 2025-08-20 16:00:00 UTC, mesma data dos registros ISO-8601 do dataset
INICIO_EPOCH = 1755705600.0

PORTAS_ABERTAS_ALVO = {21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 8180}
PORTAS_DE_OUTRAS_CATEGORIAS = {21, 53, 80, 8009, 8180}

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def checksum(dados: bytes) -> int:
    if len(dados) % 2:
        dados += b"\x00"
    soma = sum(struct.unpack(f"!{len(dados) // 2}H", dados))
    while soma >> 16:
        soma = (soma & 0xFFFF) + (soma >> 16)
    return ~soma & 0xFFFF


class Pcap:
    """Escreve pacotes Ethernet em formato pcap classico (linktype 1)."""

    def __init__(self) -> None:
        self.registros: list[tuple[float, bytes]] = []
        self.tempo = INICIO_EPOCH
        self.ip_id = 1000

    def avancar(self, segundos: float) -> None:
        self.tempo += segundos

    def proximo_id(self) -> int:
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        return self.ip_id

    def ipv4(self, src: str, dst: str, proto: int, carga: bytes, ttl: int = 64) -> None:
        cabecalho = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(carga),
            self.proximo_id(),
            0x4000,
            ttl,
            proto,
            0,
            socket.inet_aton(src),
            socket.inet_aton(dst),
        )
        cabecalho = (
            cabecalho[:10] + struct.pack("!H", checksum(cabecalho)) + cabecalho[12:]
        )
        mac_src = MAC_ATACANTE if src == ATACANTE else MAC_ALVO
        if dst == ATACANTE:
            mac_dst = MAC_ATACANTE
        elif dst == ALVO:
            mac_dst = MAC_ALVO
        elif dst.startswith("224."):
            mac_dst = MAC_MULTICAST_IGMP
        else:
            mac_dst = MAC_GATEWAY
        quadro = mac_dst + mac_src + b"\x08\x00" + cabecalho + carga
        self.registros.append((self.tempo, quadro))

    def tcp(
        self,
        src: str,
        dst: str,
        sport: int,
        dport: int,
        seq: int,
        ack: int,
        flags: int,
        carga: bytes = b"",
        janela: int = 64240,
        opcoes: bytes = b"",
    ) -> None:
        offset = (20 + len(opcoes)) // 4
        segmento = (
            struct.pack(
                "!HHIIBBHHH",
                sport,
                dport,
                seq & 0xFFFFFFFF,
                ack & 0xFFFFFFFF,
                offset << 4,
                flags,
                janela,
                0,
                0,
            )
            + opcoes
            + carga
        )
        pseudo = struct.pack(
            "!4s4sBBH",
            socket.inet_aton(src),
            socket.inet_aton(dst),
            0,
            6,
            len(segmento),
        )
        soma = struct.pack("!H", checksum(pseudo + segmento))
        segmento = segmento[:16] + soma + segmento[18:]
        self.ipv4(src, dst, 6, segmento)

    def udp(self, src: str, dst: str, sport: int, dport: int, carga: bytes) -> None:
        datagrama = struct.pack("!HHHH", sport, dport, 8 + len(carga), 0) + carga
        pseudo = struct.pack(
            "!4s4sBBH",
            socket.inet_aton(src),
            socket.inet_aton(dst),
            0,
            17,
            len(datagrama),
        )
        soma = checksum(pseudo + datagrama) or 0xFFFF
        datagrama = datagrama[:6] + struct.pack("!H", soma) + datagrama[8:]
        self.ipv4(src, dst, 17, datagrama)

    def icmp(self, src: str, dst: str, tipo: int, codigo: int, resto: bytes) -> None:
        mensagem = struct.pack("!BBH", tipo, codigo, 0) + resto
        mensagem = mensagem[:2] + struct.pack("!H", checksum(mensagem)) + mensagem[4:]
        self.ipv4(src, dst, 1, mensagem)

    def salvar(self, caminho: Path) -> None:
        caminho.parent.mkdir(parents=True, exist_ok=True)
        with caminho.open("wb") as arq:
            arq.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for tempo, quadro in self.registros:
                seg = int(tempo)
                usec = round((tempo - seg) * 1_000_000)
                if usec == 1_000_000:
                    seg, usec = seg + 1, 0
                arq.write(struct.pack("<IIII", seg, usec, len(quadro), len(quadro)))
                arq.write(quadro)


def sessao_tcp(
    pcap: Pcap,
    rng: random.Random,
    cliente: str,
    servidor: str,
    sport: int,
    dport: int,
    trocas: list[tuple[str, bytes]],
) -> None:
    """Handshake, troca de dados ('c' cliente -> servidor, 's' servidor -> cliente) e FIN."""
    seq_c = rng.randrange(1 << 32)
    seq_s = rng.randrange(1 << 32)
    mss = b"\x02\x04\x05\xb4"
    pcap.tcp(cliente, servidor, sport, dport, seq_c, 0, TCP_SYN, opcoes=mss)
    pcap.avancar(0.0003)
    pcap.tcp(
        servidor, cliente, dport, sport, seq_s, seq_c + 1, TCP_SYN | TCP_ACK, opcoes=mss
    )
    pcap.avancar(0.0002)
    seq_c += 1
    seq_s += 1
    pcap.tcp(cliente, servidor, sport, dport, seq_c, seq_s, TCP_ACK)
    for direcao, dados in trocas:
        pcap.avancar(0.002)
        if direcao == "c":
            pcap.tcp(
                cliente, servidor, sport, dport, seq_c, seq_s, TCP_PSH | TCP_ACK, dados
            )
            seq_c += len(dados)
            pcap.avancar(0.0002)
            pcap.tcp(servidor, cliente, dport, sport, seq_s, seq_c, TCP_ACK)
        else:
            pcap.tcp(
                servidor, cliente, dport, sport, seq_s, seq_c, TCP_PSH | TCP_ACK, dados
            )
            seq_s += len(dados)
            pcap.avancar(0.0002)
            pcap.tcp(cliente, servidor, sport, dport, seq_c, seq_s, TCP_ACK)
    pcap.avancar(0.001)
    pcap.tcp(cliente, servidor, sport, dport, seq_c, seq_s, TCP_FIN | TCP_ACK)
    pcap.avancar(0.0002)
    pcap.tcp(servidor, cliente, dport, sport, seq_s, seq_c + 1, TCP_FIN | TCP_ACK)
    pcap.avancar(0.0002)
    pcap.tcp(cliente, servidor, sport, dport, seq_c + 1, seq_s + 1, TCP_ACK)


def carga_ping_linux(tempo: float) -> bytes:
    """56 bytes do ping do Linux: timeval (16 bytes) + 0x10..0x37."""
    seg = int(tempo)
    return struct.pack("<QQ", seg, int((tempo - seg) * 1_000_000)) + bytes(
        range(0x10, 0x38)
    )


def cenario_icmp(pcap: Pcap, _rng: random.Random) -> None:
    """Ping sweep (nmap -sn) em 192.168.56.0/24 e ICMP flood (ping -f / hping3 --icmp)."""
    ativos = {1, 100, 101}
    for host in range(1, 255):
        dst = f"192.168.56.{host}"
        pcap.icmp(ATACANTE, dst, 8, 0, struct.pack("!HH", 0x1A2B, host))
        pcap.avancar(0.0005)
        if host in ativos:
            pcap.icmp(dst, ATACANTE, 0, 0, struct.pack("!HH", 0x1A2B, host))
            pcap.avancar(0.0002)
    pcap.avancar(1.0)
    for seq in range(1, 1501):
        corpo = struct.pack("!HH", 0x0F0F, seq) + carga_ping_linux(pcap.tempo)
        pcap.icmp(ATACANTE, ALVO, 8, 0, corpo)
        pcap.avancar(0.0001)
        pcap.icmp(ALVO, ATACANTE, 0, 0, corpo)
        pcap.avancar(0.0009)
    pcap.avancar(0.5)
    grande = bytes(1400)
    for seq in range(1, 201):
        pcap.icmp(ATACANTE, ALVO, 8, 0, struct.pack("!HH", 0x0F10, seq) + grande)
        pcap.avancar(0.001)


def cenario_tcp53(pcap: Pcap, rng: random.Random) -> None:
    """SYN flood na porta 53 (hping3 -S -p 53 --flood), janela 512 como no hping3."""
    for i in range(3000):
        sport = 1024 + (i % 64000)
        seq = rng.randrange(1 << 32)
        pcap.tcp(ATACANTE, ALVO, sport, 53, seq, 0, TCP_SYN, janela=512)
        pcap.avancar(0.0001)
        if i % 3 == 0:
            seq_s = rng.randrange(1 << 32)
            pcap.tcp(ALVO, ATACANTE, 53, sport, seq_s, seq + 1, TCP_SYN | TCP_ACK)
            pcap.avancar(0.0001)
            pcap.tcp(ATACANTE, ALVO, sport, 53, seq + 1, 0, TCP_RST, janela=0)
        pcap.avancar(0.0002)


def cenario_port_scan(pcap: Pcap, rng: random.Random) -> None:
    """Varredura SYN (nmap -sS): janela 1024 e opcao MSS, como o nmap envia."""
    sport = 45678
    mss = b"\x02\x04\x05\xb4"
    portas = [p for p in range(1, 1025) if p not in PORTAS_DE_OUTRAS_CATEGORIAS]
    rng.shuffle(portas)
    for porta in portas:
        seq = rng.randrange(1 << 32)
        pcap.tcp(ATACANTE, ALVO, sport, porta, seq, 0, TCP_SYN, janela=1024, opcoes=mss)
        pcap.avancar(0.0003)
        if porta in PORTAS_ABERTAS_ALVO:
            seq_s = rng.randrange(1 << 32)
            pcap.tcp(
                ALVO,
                ATACANTE,
                porta,
                sport,
                seq_s,
                seq + 1,
                TCP_SYN | TCP_ACK,
                opcoes=mss,
            )
            pcap.avancar(0.0002)
            pcap.tcp(ATACANTE, ALVO, sport, porta, seq + 1, 0, TCP_RST, janela=0)
        else:
            pcap.tcp(
                ALVO, ATACANTE, porta, sport, 0, seq + 1, TCP_RST | TCP_ACK, janela=0
            )
        pcap.avancar(0.0002)


def requisicao_http(
    caminho: str, user_agent: str, porta: int, extra: str = ""
) -> bytes:
    host = ALVO if porta == 80 else f"{ALVO}:{porta}"
    return (
        f"GET {caminho} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\n"
        f"{extra}Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode()


def resposta_http(status: str, corpo: bytes) -> bytes:
    cabecalho = (
        f"HTTP/1.1 {status}\r\nServer: Apache/2.2.8 (Ubuntu) DAV/2\r\n"
        f"Content-Length: {len(corpo)}\r\nContent-Type: text/html\r\n"
        "Connection: close\r\n\r\n"
    )
    return cabecalho.encode() + corpo


def cenario_web(pcap: Pcap, rng: random.Random) -> None:
    """Varredura web (nikto), SQL injection (sqlmap) e forca bruta no Tomcat (8180)."""
    nikto = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:{:06d})"
    sqlmap = "sqlmap/1.9.8#stable (https://sqlmap.org)"
    pedidos = [
        ("/", nikto.format(1)),
        ("/phpmyadmin/", nikto.format(2)),
        ("/../../../../../../etc/passwd", nikto.format(3)),
        ("/cgi-bin/test-cgi", nikto.format(4)),
        ("/index.php?page=../../../../etc/passwd", nikto.format(5)),
        (
            (
                "/dvwa/vulnerabilities/sqli/?id=1%27%20UNION%20ALL%20SELECT%20user,password"
                "%20FROM%20users--%20-&Submit=Submit"
            ),
            sqlmap,
        ),
        (
            "/dvwa/vulnerabilities/sqli/?id=1%27%20AND%201=1%20--%20&Submit=Submit",
            sqlmap,
        ),
        (
            (
                "/mutillidae/index.php?page=user-info.php&username=admin%27%20OR%201=1--%20"
                "&password=x"
            ),
            sqlmap,
        ),
    ]
    sport = 50000
    for caminho, agente in pedidos:
        sport += 1
        trocas = [
            ("c", requisicao_http(caminho, agente, 80)),
            ("s", resposta_http("404 Not Found", b"<html>Not Found</html>")),
        ]
        sessao_tcp(pcap, rng, ATACANTE, ALVO, sport, 80, trocas)
        pcap.avancar(0.05)
    for usuario, senha in [("admin", "admin"), ("tomcat", "tomcat"), ("root", "root")]:
        sport += 1
        cred = base64.b64encode(f"{usuario}:{senha}".encode()).decode()
        extra = f"Authorization: Basic {cred}\r\n"
        trocas = [
            ("c", requisicao_http("/manager/html", "Mozilla/5.0", 8180, extra)),
            ("s", resposta_http("401 Unauthorized", b"<html>401</html>")),
        ]
        sessao_tcp(pcap, rng, ATACANTE, ALVO, sport, 8180, trocas)
        pcap.avancar(0.05)


def cenario_ftp(pcap: Pcap, rng: random.Random) -> None:
    """Forca bruta FTP (hydra): varias sessoes com '530 Login incorrect.'"""
    senhas = ["123456", "password", "admin", "msfadmin1", "qwerty", "letmein", "root"]
    sport = 40000
    for tentativa in range(30):
        sport += 1
        senha = senhas[tentativa % len(senhas)] + str(tentativa)
        trocas = [
            ("s", b"220 (vsFTPd 2.3.4)\r\n"),
            ("c", b"USER msfadmin\r\n"),
            ("s", b"331 Please specify the password.\r\n"),
            ("c", f"PASS {senha}\r\n".encode()),
            ("s", b"530 Login incorrect.\r\n"),
            ("c", b"QUIT\r\n"),
            ("s", b"221 Goodbye.\r\n"),
        ]
        sessao_tcp(pcap, rng, ATACANTE, ALVO, sport, 21, trocas)
        pcap.avancar(0.1)


def cenario_udp(pcap: Pcap, _rng: random.Random) -> None:
    """Varredura UDP (nmap -sU) com sondas DNS version.bind, SNMP public, NBNS e NTP."""
    version_bind = bytes.fromhex(
        "1234010000010000000000000776657273696f6e0462696e640000100003"
    )
    snmp_public = bytes.fromhex(
        "302602010004067075626c6963a019020400000001020100020100300b300906052b060102010500"
    )
    nbns = bytes.fromhex(
        "80f00010000100000000000020434b414141414141414141414141414141414141414141414141414141414141410000210001"
    )
    ntp = bytes.fromhex("e3000000" + "00" * 44)
    sondas = [(53, version_bind), (161, snmp_public), (137, nbns), (123, ntp)]
    for porta in range(1, 201):
        sondas.append((1000 + porta, b""))
    for porta, carga in sondas:
        pcap.udp(ATACANTE, ALVO, 61000, porta, carga)
        pcap.avancar(0.0005)
        if porta >= 1000:
            ip_original = struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                28,
                0,
                0,
                64,
                17,
                0,
                socket.inet_aton(ATACANTE),
                socket.inet_aton(ALVO),
            )
            udp_original = struct.pack("!HHHH", 61000, porta, 8, 0)
            pcap.icmp(
                ALVO, ATACANTE, 3, 3, b"\x00\x00\x00\x00" + ip_original + udp_original
            )
            pcap.avancar(0.0005)


def cenario_outros(pcap: Pcap, _rng: random.Random) -> None:
    """Outros protocolos: IGMPv2 membership report (proto 2)."""
    for _ in range(5):
        corpo = struct.pack("!BBH4s", 0x16, 0, 0, socket.inet_aton("224.0.0.22"))
        corpo = corpo[:2] + struct.pack("!H", checksum(corpo)) + corpo[4:]
        pcap.ipv4(ALVO, "224.0.0.22", 2, corpo, ttl=1)
        pcap.avancar(1.0)


CENARIOS = [
    (
        "ICMP Flood / Ping Sweep (ICMP)",
        "nmap -sn em /24 + ping flood + ICMP grande",
        cenario_icmp,
    ),
    ("TCP Porta 53 (DNS / Flood)", "SYN flood na porta 53 (hping3)", cenario_tcp53),
    ("TCP Varredura / Port Scan (Port Scan)", "nmap -sS em 1-1024", cenario_port_scan),
    ("Web / HTTP (Portas 80/8180/8009)", "nikto, sqlmap e Tomcat manager", cenario_web),
    ("FTP / Brute Force (Porta 21)", "hydra: 30 logins invalidos", cenario_ftp),
    ("Tráfego UDP (Portas Diversas)", "nmap -sU com sondas", cenario_udp),
    ("Outros Protocolos (IPv6-ICMP/IGMP)", "IGMPv2 membership report", cenario_outros),
]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("saida", type=Path, help="caminho do .pcap a gerar")
    args = parser.parse_args()

    rng = random.Random(14)
    pcap = Pcap()
    resumo = []
    for categoria, descricao, funcao in CENARIOS:
        antes = len(pcap.registros)
        inicio = pcap.tempo
        funcao(pcap, rng)
        resumo.append(
            {
                "categoria": categoria,
                "cenario": descricao,
                "pacotes": len(pcap.registros) - antes,
                "inicio_epoch": round(inicio, 6),
                "fim_epoch": round(pcap.tempo, 6),
            }
        )
        pcap.avancar(5.0)

    pcap.salvar(args.saida)
    descricao = args.saida.with_suffix(".cenarios.json")
    descricao.write_text(
        json.dumps(resumo, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"PCAP gerado: {args.saida} ({len(pcap.registros)} pacotes)")
    print(f"Cenarios: {descricao}")


if __name__ == "__main__":
    main()
