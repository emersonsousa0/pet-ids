"""Cobertura das regras do Suricata sobre o ranking 80/20 de ataques (IDS 14).

Le o eve.json gerado pelo Suricata para um PCAP e responde, para cada categoria
do ranking de Pareto da IDS 6, se as regras geraram alerta (cobre) ou nao.

A categoria de cada fluxo usa a MESMA heuristica de scripts/analise_pareto.py
(protocolo + porta de destino). Para alertas, a categoria vem do evento 'flow'
com o mesmo flow_id; sem ele, usa a tupla do proprio alerta (corrigindo a
direcao quando o alerta e servidor -> cliente).

Status por categoria:
    COBERTA            >= 1 alerta de regra ET Open (msg 'ET ...' ou 'GPL ...')
    SO_MOTOR           so alertas de eventos do motor (msg 'SURICATA ...')
    NAO_COBERTA        ha fluxos da categoria no eve.json e nenhum alerta
    SEM_FLUXO          nenhum fluxo da categoria no eve.json (nao da para avaliar):
                       o PCAP nao tem esse trafego ou o Suricata nao cria fluxo
                       para o protocolo (ex.: IGMP)

Para explicar uma categoria nao coberta, o relatorio tambem mostra o estado
(habilitada, desabilitada ou ausente) de algumas regras de referencia do ET Open
escolhidas para cada categoria (REGRAS_REFERENCIA). Assim da para distinguir
"nao ha regra", "ha regra, mas vem desabilitada" e "ha regra, mas nao disparou".

Usa apenas a biblioteca padrao (Python 3.9, roda no contêiner do Suricata).

Uso:
    python3 cobertura_pareto.py --eve eve.json --regras suricata.rules --saida DIR
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ICMP = "ICMP Flood / Ping Sweep (ICMP)"
TCP53 = "TCP Porta 53 (DNS / Flood)"
SCAN = "TCP Varredura / Port Scan (Port Scan)"
WEB = "Web / HTTP (Portas 80/8180/8009)"
FTP = "FTP / Brute Force (Porta 21)"
UDP = "Tráfego UDP (Portas Diversas)"
PROTO0 = "Registros Anômalos / Zerados (Proto 0)"
OUTROS = "Outros Protocolos (IPv6-ICMP/IGMP)"

# Ranking por Impacto CIA da IDS 6 (docs/experimentos/ids-06-analise-pareto.md).
# (categoria, prioritaria no corte 80/20)
RANKING_PARETO = [
    (ICMP, True),
    (TCP53, True),
    (SCAN, True),
    (WEB, False),
    (FTP, False),
    (UDP, False),
    (PROTO0, False),
    (OUTROS, False),
]

PORTAS_WEB = {80, 8180, 8009}

# Regras do ET Open que tratam do ataque de cada categoria (SIDs conferidos no
# ET Open 11345). Nao e uma lista exaustiva: serve para mostrar se a deteccao
# existe no ruleset e se vem habilitada.
REGRAS_REFERENCIA = {
    ICMP: [2100366, 2100384, 2100469],
    TCP53: [2100255, 2019404],
    SCAN: [2009582, 2000537, 2009583, 2009584, 2000545, 2100628],
    WEB: [2002677, 2008538, 2010963, 2049400, 2009217],
    FTP: [2002383, 2013188],
    UDP: [2101411, 2101616, 2016016],
    PROTO0: [],
    OUTROS: [],
}


def normalizar_protocolo(valor: object) -> str:
    """Igual a scripts/analise_pareto.py."""
    v = str(valor).strip().upper()
    if v in ["6", "6.0", "TCP"]:
        return "TCP (6)"
    if v in ["1", "1.0", "ICMP"]:
        return "ICMP (1)"
    if v in ["17", "17.0", "UDP"]:
        return "UDP (17)"
    if v in ["0", "0.0"]:
        return "HOPOPT/Zero (0)"
    return v


def classificar(proto: object, porta_destino: object) -> str:
    """Mesma regra de classificar_padrao_ataque() em scripts/analise_pareto.py."""
    p = normalizar_protocolo(proto)
    try:
        porta = int(porta_destino) if porta_destino is not None else None
    except (TypeError, ValueError):
        porta = None
    if p == "ICMP (1)":
        return ICMP
    if p == "TCP (6)" and porta == 53:
        return TCP53
    if p == "TCP (6)" and porta in PORTAS_WEB:
        return WEB
    if p == "TCP (6)" and porta == 21:
        return FTP
    if p == "TCP (6)":
        return SCAN
    if p == "HOPOPT/Zero (0)":
        return PROTO0
    if p == "UDP (17)":
        return UDP
    return OUTROS


def origem_da_regra(assinatura: str) -> str:
    if assinatura.startswith(("ET ", "GPL ")):
        return "et_open"
    if assinatura.startswith("SURICATA "):
        return "motor"
    return "outra"


def ler_ranking(caminho: Path | None) -> list[tuple[str, bool]]:
    """Usa a tabela gerada por scripts/analise_pareto.py, se informada."""
    if caminho is None:
        return list(RANKING_PARETO)
    ranking = []
    with caminho.open(encoding="utf-8") as arq:
        for linha in csv.DictReader(arq):
            prioritaria = linha["Prioritário (Top 80% CIA)"].strip().upper() == "SIM"
            ranking.append((linha["Categoria Inferida"].strip(), prioritaria))
    return ranking


def ler_eve(caminho: Path) -> tuple[dict[int, dict], list[dict], Counter]:
    fluxos: dict[int, dict] = {}
    alertas: list[dict] = []
    tipos: Counter = Counter()
    with caminho.open(encoding="utf-8") as arq:
        for linha in arq:
            linha = linha.strip()
            if not linha:
                continue
            evento = json.loads(linha)
            tipo = evento.get("event_type")
            tipos[tipo] += 1
            if tipo == "flow":
                fluxos[evento.get("flow_id")] = evento
            elif tipo == "alert":
                alertas.append(evento)
    return fluxos, alertas, tipos


def categoria_do_alerta(alerta: dict, fluxos: dict[int, dict]) -> str:
    fluxo = fluxos.get(alerta.get("flow_id"))
    if fluxo is not None:
        return classificar(fluxo.get("proto"), fluxo.get("dest_port"))
    porta = alerta.get("dest_port")
    if alerta.get("direction") == "to_client":
        porta = alerta.get("src_port")
    return classificar(alerta.get("proto"), porta)


REGRA = re.compile(r"^(#\s*)?(alert|drop|reject|pass)\s.*\bsid:\s*(\d+)\s*;")
MSG = re.compile(r'msg:\s*"([^"]*)"')


def ler_regras(caminho: Path | None) -> tuple[dict[int, dict], int]:
    """Indexa o suricata.rules: sid -> {habilitada, msg}. Retorna tambem o total habilitado."""
    regras: dict[int, dict] = {}
    habilitadas = 0
    if caminho is None or not caminho.exists():
        return regras, habilitadas
    with caminho.open(encoding="utf-8", errors="replace") as arq:
        for linha in arq:
            m = REGRA.match(linha.strip())
            if not m:
                continue
            ativa = m.group(1) is None
            habilitadas += ativa
            msg = MSG.search(linha)
            regras[int(m.group(3))] = {
                "habilitada": ativa,
                "msg": msg.group(1) if msg else "",
            }
    return regras, habilitadas


def estado_referencias(categoria: str, regras: dict[int, dict]) -> list[dict]:
    estado = []
    for sid in REGRAS_REFERENCIA.get(categoria, []):
        regra = regras.get(sid)
        if regra is None:
            situacao, msg = "ausente", ""
        else:
            situacao = "habilitada" if regra["habilitada"] else "desabilitada"
            msg = regra["msg"]
        estado.append({"signature_id": sid, "signature": msg, "estado": situacao})
    return estado


def calcular(
    fluxos: dict[int, dict],
    alertas: list[dict],
    ranking: list[tuple[str, bool]],
    regras: dict[int, dict],
) -> list[dict]:
    fluxos_por_cat: Counter = Counter()
    for fluxo in fluxos.values():
        fluxos_por_cat[classificar(fluxo.get("proto"), fluxo.get("dest_port"))] += 1

    alertas_por_cat: dict[str, Counter] = defaultdict(Counter)
    fluxos_alertados: dict[str, set] = defaultdict(set)
    nomes: dict[int, tuple[str, str]] = {}
    for alerta in alertas:
        dados = alerta.get("alert", {})
        sid = dados.get("signature_id")
        nomes[sid] = (dados.get("signature", ""), dados.get("category", ""))
        categoria = categoria_do_alerta(alerta, fluxos)
        alertas_por_cat[categoria][sid] += 1
        fluxos_alertados[categoria].add(alerta.get("flow_id"))

    linhas = []
    for posicao, (categoria, prioritaria) in enumerate(ranking, start=1):
        por_sid = alertas_por_cat.get(categoria, Counter())
        et = sum(
            n for s, n in por_sid.items() if origem_da_regra(nomes[s][0]) == "et_open"
        )
        motor = sum(
            n for s, n in por_sid.items() if origem_da_regra(nomes[s][0]) == "motor"
        )
        if et:
            status = "COBERTA"
        elif motor:
            status = "SO_MOTOR"
        elif fluxos_por_cat.get(categoria, 0) > 0:
            status = "NAO_COBERTA"
        else:
            status = "SEM_FLUXO"
        referencias = estado_referencias(categoria, regras)
        linhas.append(
            {
                "ranking": posicao,
                "categoria": categoria,
                "prioritaria_80_20": prioritaria,
                "status": status,
                "fluxos_no_eve": fluxos_por_cat.get(categoria, 0),
                "fluxos_com_alerta": len(fluxos_alertados.get(categoria, set())),
                "alertas_et_open": et,
                "alertas_motor": motor,
                "alertas_total": sum(por_sid.values()),
                "assinaturas": [
                    {
                        "signature_id": sid,
                        "signature": nomes[sid][0],
                        "category": nomes[sid][1],
                        "origem": origem_da_regra(nomes[sid][0]),
                        "alertas": n,
                    }
                    for sid, n in sorted(
                        por_sid.items(), key=lambda item: (-item[1], item[0])
                    )
                ],
                "regras_referencia": referencias,
            }
        )
    return linhas


ROTULO_STATUS = {
    "COBERTA": "Coberta",
    "SO_MOTOR": "Só eventos do motor",
    "NAO_COBERTA": "Não coberta",
    "SEM_FLUXO": "Sem fluxo no eve.json",
}


def resumo_referencias(referencias: list[dict]) -> str:
    if not referencias:
        return "-"
    contagem = Counter(r["estado"] for r in referencias)
    return (
        f"{contagem['habilitada']} / {contagem['desabilitada']} / {contagem['ausente']}"
    )


def gerar_markdown(resultado: dict) -> str:
    linhas = resultado["categorias"]
    md = [
        "# Cobertura das regras do Suricata sobre o ranking 80/20 (IDS 14)",
        "",
        f"- eve.json: `{resultado['eve']}`",
        f"- Perfil de rede: `{resultado['perfil_rede']}`",
        f"- Alertas no eve.json: {resultado['alertas_total']}",
        f"- Fluxos no eve.json: {resultado['fluxos_total']}",
        f"- Regras habilitadas no suricata.rules: {resultado['regras_habilitadas']}",
        "",
        (
            "| # | Categoria | 80/20 | Status | Fluxos | Fluxos c/ alerta "
            "| Alertas ET Open | Alertas motor | Regras de referência (hab./desab./ausentes) |"
        ),
        "|---:|---|:---:|---|---:|---:|---:|---:|:---:|",
    ]
    for c in linhas:
        md.append(
            f"| {c['ranking']} | {c['categoria']} | {'SIM' if c['prioritaria_80_20'] else 'NÃO'} "
            f"| {ROTULO_STATUS[c['status']]} | {c['fluxos_no_eve']} | {c['fluxos_com_alerta']} "
            f"| {c['alertas_et_open']} | {c['alertas_motor']} "
            f"| {resumo_referencias(c['regras_referencia'])} |"
        )

    def nomes(filtro) -> str:
        selecionadas = [c["categoria"] for c in linhas if filtro(c)]
        return ", ".join(selecionadas) if selecionadas else "(nenhuma)"

    nao_cobre = ("NAO_COBERTA", "SO_MOTOR")
    md += [
        "",
        "## Resumo do ranking 80/20",
        "",
        "- **Prioritárias cobertas:** "
        + nomes(lambda c: c["prioritaria_80_20"] and c["status"] == "COBERTA"),
        "- **Prioritárias não cobertas:** "
        + nomes(lambda c: c["prioritaria_80_20"] and c["status"] in nao_cobre),
        "- **Prioritárias sem fluxo no eve.json:** "
        + nomes(lambda c: c["prioritaria_80_20"] and c["status"] == "SEM_FLUXO"),
        "- **Demais cobertas:** "
        + nomes(lambda c: not c["prioritaria_80_20"] and c["status"] == "COBERTA"),
        "- **Demais não cobertas:** "
        + nomes(lambda c: not c["prioritaria_80_20"] and c["status"] in nao_cobre),
        "",
        "## Detalhe por categoria",
        "",
    ]
    for c in linhas:
        md += [
            f"### {c['ranking']}. {c['categoria']} — {ROTULO_STATUS[c['status']]}",
            "",
        ]
        if c["assinaturas"]:
            md += ["Alertas gerados:", ""]
            md += ["| SID | Assinatura | Origem | Alertas |", "|---:|---|---|---:|"]
            for a in c["assinaturas"]:
                md.append(
                    f"| {a['signature_id']} | {a['signature']} | {a['origem']} | {a['alertas']} |"
                )
            md.append("")
        if c["regras_referencia"]:
            md += ["Regras de referência no ruleset:", ""]
            md += ["| SID | Assinatura | Estado |", "|---:|---|---|"]
            for r in c["regras_referencia"]:
                md.append(f"| {r['signature_id']} | {r['signature']} | {r['estado']} |")
            md.append("")
        if not c["assinaturas"] and not c["regras_referencia"]:
            md += ["Sem alertas e sem regra de referência definida.", ""]
    md += [
        "## Como ler",
        "",
        "- A categoria vem da heurística da IDS 6 (protocolo + porta de destino), não do nome",
        "  do ataque. Um alerta conta para a categoria do fluxo em que disparou.",
        "- **Coberta:** ao menos um alerta de regra ET Open (`ET ...`/`GPL ...`).",
        "- **Só eventos do motor:** só alertas `SURICATA ...` (decodificador/stream/app-layer),",
        "  que indicam anomalia de protocolo, não o ataque.",
        "- **Sem fluxo no eve.json:** o PCAP não tem esse tráfego ou o Suricata não cria",
        "  fluxo para o protocolo (ex.: IGMP); a categoria não pôde ser avaliada.",
        "- **Regras de referência:** regras do ET Open escolhidas por tratarem do ataque da",
        "  categoria. 'desabilitada' significa que a regra existe, mas vem comentada no",
        "  ET Open e só dispara se for habilitada (ex.: `enable.conf` do suricata-update).",
        "- **Perfil de rede `padrao`:** `HOME_NET` do suricata.yaml inclui 192.168.0.0/16;",
        "  atacante e alvo na mesma rede ficam ambos em `HOME_NET` e as regras",
        "  `$EXTERNAL_NET -> $HOME_NET` não disparam. O perfil `laboratorio` usa",
        "  `EXTERNAL_NET=any`.",
        "- O resultado vale para o PCAP analisado. Outro tráfego pode mudar a cobertura.",
        "",
    ]
    return "\n".join(md)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--eve", type=Path, required=True, help="eve.json do Suricata")
    parser.add_argument("--regras", type=Path, help="suricata.rules usado na execucao")
    parser.add_argument(
        "--ranking",
        type=Path,
        help="tabela_pareto_dataset_completo.csv da IDS 6 (padrao: ranking embutido)",
    )
    parser.add_argument("--saida", type=Path, required=True, help="diretorio de saida")
    parser.add_argument(
        "--perfil", default="padrao", help="perfil de rede usado (registro)"
    )
    args = parser.parse_args()

    fluxos, alertas, tipos = ler_eve(args.eve)
    regras, habilitadas = ler_regras(args.regras)
    categorias = calcular(fluxos, alertas, ler_ranking(args.ranking), regras)
    resultado = {
        "eve": str(args.eve),
        "perfil_rede": args.perfil,
        "eventos_por_tipo": dict(sorted(tipos.items(), key=lambda item: str(item[0]))),
        "alertas_total": len(alertas),
        "fluxos_total": len(fluxos),
        "regras_habilitadas": habilitadas,
        "categorias": categorias,
        "cobertas": [c["categoria"] for c in categorias if c["status"] == "COBERTA"],
        "nao_cobertas": [
            c["categoria"]
            for c in categorias
            if c["status"] in ("NAO_COBERTA", "SO_MOTOR")
        ],
        "sem_fluxo": [c["categoria"] for c in categorias if c["status"] == "SEM_FLUXO"],
    }

    args.saida.mkdir(parents=True, exist_ok=True)
    (args.saida / "cobertura_pareto.json").write_text(
        json.dumps(resultado, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (args.saida / "cobertura_pareto.md").write_text(
        gerar_markdown(resultado), encoding="utf-8"
    )

    for c in categorias:
        marca = "*" if c["prioritaria_80_20"] else " "
        print(
            f"{marca} {c['ranking']}. {c['categoria']:<42} {ROTULO_STATUS[c['status']]}"
        )
    print("(* = prioritaria no corte 80/20)")


if __name__ == "__main__":
    main()
