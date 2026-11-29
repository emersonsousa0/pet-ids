
import json
import csv
from pathlib import Path
from collections import Counter
from datetime import datetime

# Arquivos de entrada e saída
ARQUIVO_ENTRADA = "/var/log/suricata/eve.json"
PASTA_SAIDA = Path(__file__).parent

CAMPOS_FLOW = [
    "timestamp", "flow_id", "in_iface",
    "src_ip", "src_port", "dest_ip", "dest_port",
    "proto", "ip_v",
    "pkts_toserver", "pkts_toclient",
    "bytes_toserver", "bytes_toclient",
    "start", "end", "age", "state", "reason",
    "alerted", "tcp_flags",
    "dur_calculada_s",
    "sload_bytes_s", "dload_bytes_s",
    "smeansz_bytes_pkt", "dmeansz_bytes_pkt"
]

CAMPOS_ALERT = [
    "timestamp", "flow_id", "in_iface",
    "src_ip", "src_port", "dest_ip", "dest_port",
    "proto", "ip_v", "icmp_type", "icmp_code",
    "direction", "action", "gid", "signature_id",
    "rev", "signature", "category", "severity"
]

CAMPOS_APP = [
    "event_type", "timestamp", "flow_id",
    "src_ip", "src_port", "dest_ip", "dest_port",
    "proto", "app_protocol",
    "hostname", "url", "http_method",
    "http_status", "http_content_type",
    "dns_type", "dns_rrname", "dns_rrtype", "dns_rcode",
    "tls_sni", "tls_version", "tls_subject", "tls_issuerdn",
    "app_data_json"
]

def salvar_csv(nome, campos, dados):
    caminho = PASTA_SAIDA / nome

    with open(caminho, "w", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(
            arquivo,
            fieldnames=campos,
            delimiter=";",
            extrasaction="ignore"
        )
        escritor.writeheader()
        escritor.writerows(dados)

    print(f"Arquivo criado: {caminho}")

def calcular_duracao(inicio, fim):
    if not inicio or not fim:
        return None

    try:
        data_inicio = datetime.fromisoformat(
            str(inicio).replace("Z", "+00:00")
        )
        data_fim = datetime.fromisoformat(
            str(fim).replace("Z", "+00:00")
        )

        return max(0, (data_fim - data_inicio).total_seconds())

    except (ValueError, TypeError):
        return None

def numero(valor):
    try:
        if valor is None or valor == "":
            return None
        return float(valor)
    except (ValueError, TypeError):
        return None

def transformar():
    flows = []
    alerts = []
    apps = []
    tipos_eventos = Counter()
    erros_json = 0

    entrada = Path(ARQUIVO_ENTRADA)

    if not entrada.exists():
        print(f"ERRO: arquivo não encontrado: {entrada}")
        return

    with entrada.open("r", encoding="utf-8") as arquivo:
        for linha in arquivo:
            try:
                evento = json.loads(linha)
            except json.JSONDecodeError:
                erros_json += 1
                continue

            tipo = evento.get("event_type", "desconhecido")
            tipos_eventos[tipo] += 1

            # EVENTOS FLOW
            if tipo == "flow":
                fluxo = evento.get("flow") or {}
                tcp = evento.get("tcp") or {}

                inicio = fluxo.get("start")
                fim = fluxo.get("end")
                duracao = calcular_duracao(inicio, fim)

                pacotes_origem = numero(
                    fluxo.get("pkts_toserver")
                )
                pacotes_destino = numero(
                    fluxo.get("pkts_toclient")
                )

                bytes_origem = numero(
                    fluxo.get("bytes_toserver")
                )
                bytes_destino = numero(
                    fluxo.get("bytes_toclient")
                )

                registro = {
                    "timestamp": evento.get("timestamp"),
                    "flow_id": evento.get("flow_id"),
                    "in_iface": evento.get("in_iface"),
                    "src_ip": evento.get("src_ip"),
                    "src_port": evento.get("src_port"),
                    "dest_ip": evento.get("dest_ip"),
                    "dest_port": evento.get("dest_port"),
                    "proto": evento.get("proto"),
                    "ip_v": evento.get("ip_v"),
                    "pkts_toserver": fluxo.get("pkts_toserver"),
                    "pkts_toclient": fluxo.get("pkts_toclient"),
                    "bytes_toserver": fluxo.get("bytes_toserver"),
                    "bytes_toclient": fluxo.get("bytes_toclient"),
                    "start": inicio,
                    "end": fim,
                    "age": fluxo.get("age"),
                    "state": fluxo.get("state"),
                    "reason": fluxo.get("reason"),
                    "alerted": fluxo.get("alerted"),
                    "tcp_flags": tcp.get("tcp_flags"),

                    "dur_calculada_s": duracao,

                    "sload_bytes_s": (
                        bytes_origem / duracao
                        if duracao and bytes_origem is not None
                        else None
                    ),

                    "dload_bytes_s": (
                        bytes_destino / duracao
                        if duracao and bytes_destino is not None
                        else None
                    ),

                    "smeansz_bytes_pkt": (
                        bytes_origem / pacotes_origem
                        if pacotes_origem and bytes_origem is not None
                        else None
                    ),

                    "dmeansz_bytes_pkt": (
                        bytes_destino / pacotes_destino
                        if pacotes_destino and bytes_destino is not None
                        else None
                    )
                }

                flows.append(registro)

            # EVENTOS ALERT
            elif tipo == "alert":
                alerta = evento.get("alert") or {}

                registro = {
                    "timestamp": evento.get("timestamp"),
                    "flow_id": evento.get("flow_id"),
                    "in_iface": evento.get("in_iface"),
                    "src_ip": evento.get("src_ip"),
                    "src_port": evento.get("src_port"),
                    "dest_ip": evento.get("dest_ip"),
                    "dest_port": evento.get("dest_port"),
                    "proto": evento.get("proto"),
                    "ip_v": evento.get("ip_v"),
                    "icmp_type": evento.get("icmp_type"),
                    "icmp_code": evento.get("icmp_code"),
                    "direction": evento.get("direction"),
                    "action": alerta.get("action"),
                    "gid": alerta.get("gid"),
                    "signature_id": alerta.get("signature_id"),
                    "rev": alerta.get("rev"),
                    "signature": alerta.get("signature"),
                    "category": alerta.get("category"),
                    "severity": alerta.get("severity")
                }

                alerts.append(registro)

            # EVENTOS DE APLICACAO: HTTP, DNS E TLS
            elif tipo in ("http", "dns", "tls"):
                dados = evento.get(tipo) or {}

                # Informacoes DNS ficam dentro de queries
                consultas = dados.get("queries") or []

                dns_rrname = ", ".join(
                    q.get("rrname", "")
                    for q in consultas
                    if q.get("rrname")
                )

                dns_rrtype = ", ".join(
                    q.get("rrtype", "")
                    for q in consultas
                    if q.get("rrtype")
                )

                registro = {
                    "event_type": tipo,
                    "timestamp": evento.get("timestamp"),
                    "flow_id": evento.get("flow_id"),
                    "src_ip": evento.get("src_ip"),
                    "src_port": evento.get("src_port"),
                    "dest_ip": evento.get("dest_ip"),
                    "dest_port": evento.get("dest_port"),
                    "proto": evento.get("proto"),
                    "app_protocol": evento.get("app_proto"),

                    "hostname": (
                        dados.get("hostname")
                        or dados.get("http_host")
                    ) if tipo == "http" else None,

                    "url": dados.get("url") if tipo == "http" else None,
                    "http_method": dados.get("http_method") if tipo == "http" else None,
                    "http_status": dados.get("status") if tipo == "http" else None,
                    "http_content_type": dados.get("http_content_type") if tipo == "http" else None,

                    "dns_type": dados.get("type") if tipo == "dns" else None,
                    "dns_rrname": dns_rrname if tipo == "dns" else None,
                    "dns_rrtype": dns_rrtype if tipo == "dns" else None,
                    "dns_rcode": dados.get("rcode") if tipo == "dns" else None,

                    "tls_sni": dados.get("sni") if tipo == "tls" else None,
                    "tls_version": dados.get("version") if tipo == "tls" else None,
                    "tls_subject": dados.get("subject") if tipo == "tls" else None,
                    "tls_issuerdn": dados.get("issuerdn") if tipo == "tls" else None,

                    "app_data_json": json.dumps(
                        dados,
                        ensure_ascii=False
                    )
                }

                apps.append(registro)
    # EXPORTACAO DOS ARQUIVOS
    salvar_csv("fluxos_suricata.csv", CAMPOS_FLOW, flows)
    salvar_csv("alertas_suricata.csv", CAMPOS_ALERT, alerts)
    salvar_csv(
        "eventos_aplicacao_suricata.csv",
        CAMPOS_APP,
        apps
    )

    resumo = [
        {"tipo_evento": tipo, "quantidade": quantidade}
        for tipo, quantidade in sorted(tipos_eventos.items())
    ]

    salvar_csv(
        "resumo_eventos.csv",
        ["tipo_evento", "quantidade"],
        resumo
    )

    print("\n===== RESULTADO DA TRANSFORMACAO =====")
    print(f"Fluxos encontrados: {len(flows)}")
    print(f"Alertas encontrados: {len(alerts)}")
    print(f"Eventos de aplicacao: {len(apps)}")
    print(f"Tipos de eventos: {len(tipos_eventos)}")
    print(f"Linhas JSON invalidas: {erros_json}")
    print("Transformacao concluida!")

if __name__ == "__main__":
    transformar()
