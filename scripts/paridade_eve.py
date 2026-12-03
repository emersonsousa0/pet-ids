"""Teste de paridade entre dois eve.json do mesmo PCAP (IDS 12 x IDS 14).

Responde se trocar a versao/configuracao do Suricata muda as features que o
conversor da IDS 12 (scripts/transforma_eve.py) extrai dos eventos 'flow'.

1. Aplica o build_row() do transforma_eve.py aos eventos 'flow' de cada eve.json.
2. Casa as linhas pela chave (src_ip, src_port, dst_ip, dst_port, proto, stime).
3. Conta divergencias por coluna e mostra exemplos.
4. Lista campos do evento 'flow' (achatados, ex.: flow.state) presentes so em um lado,
   que podem virar colunas no futuro.

Uso:
    python scripts/paridade_eve.py --a data/paridade/v604/eve.json --rotulo-a 6.0.4 \
        --b data/paridade/v803/eve.json --rotulo-b 8.0.3 --saida data/paridade
"""

import argparse
import importlib.util
import json
from collections import Counter
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
CHAVE = ("src_ip", "src_port", "dst_ip", "dst_port", "proto", "stime")


def carregar_conversor():
    caminho = RAIZ / "scripts" / "transforma_eve.py"
    spec = importlib.util.spec_from_file_location("transforma_eve", caminho)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def achatar(objeto: dict, prefixo: str = "") -> set[str]:
    campos = set()
    for chave, valor in objeto.items():
        nome = f"{prefixo}{chave}"
        if isinstance(valor, dict):
            campos |= achatar(valor, nome + ".")
        else:
            campos.add(nome)
    return campos


def ler(caminho: Path, conversor) -> tuple[dict, Counter, Counter]:
    linhas: dict[tuple, dict] = {}
    repeticoes: Counter = Counter()
    tipos: Counter = Counter()
    campos: Counter = Counter()
    with caminho.open(encoding="utf-8") as arq:
        for bruta in arq:
            if not bruta.strip():
                continue
            evento = json.loads(bruta)
            tipos[evento.get("event_type")] += 1
            if evento.get("event_type") != "flow":
                continue
            campos.update(achatar(evento))
            linha = conversor.build_row(evento)
            chave = tuple(str(linha[c]) for c in CHAVE)
            repeticoes[chave] += 1
            linhas[(*chave, repeticoes[chave])] = linha
    return linhas, tipos, campos


def comparar(a: dict, b: dict, colunas: list[str]) -> dict:
    comuns = sorted(set(a) & set(b))
    divergencias = {}
    for coluna in colunas:
        exemplos = [
            {"chave": list(k[:-1]), "a": a[k][coluna], "b": b[k][coluna]}
            for k in comuns
            if str(a[k][coluna]) != str(b[k][coluna])
        ]
        divergencias[coluna] = {"linhas": len(exemplos), "exemplos": exemplos[:3]}
    return {
        "linhas_a": len(a),
        "linhas_b": len(b),
        "casadas": len(comuns),
        "so_em_a": len(set(a) - set(b)),
        "so_em_b": len(set(b) - set(a)),
        "colunas": divergencias,
    }


def markdown(r: dict) -> str:
    a, b = r["rotulo_a"], r["rotulo_b"]
    c = r["comparacao"]
    md = [
        f"# Paridade do conversor da IDS 12: Suricata {a} x {b}",
        "",
        f"- Linhas de fluxo: {a} = {c['linhas_a']}, {b} = {c['linhas_b']}",
        f"- Casadas pela chave {', '.join(CHAVE)}: {c['casadas']}",
        f"- Só em {a}: {c['so_em_a']}; só em {b}: {c['so_em_b']}",
        "",
        "| Coluna do CSV | Linhas divergentes |",
        "|---|---:|",
    ]
    md += [f"| `{col}` | {d['linhas']} |" for col, d in c["colunas"].items()]
    divergentes = {col: d for col, d in c["colunas"].items() if d["linhas"]}
    if divergentes:
        md += ["", "## Exemplos de divergência", ""]
        for col, d in divergentes.items():
            for e in d["exemplos"]:
                md.append(
                    f"- `{col}` em {tuple(e['chave'])}: {a}=`{e['a']}`, {b}=`{e['b']}`"
                )
    md += [
        "",
        "## Campos do evento `flow` presentes só em uma versão",
        "",
        f"- Só em {a}: "
        + (", ".join(f"`{x}`" for x in r["campos_so_a"]) or "(nenhum)"),
        f"- Só em {b}: "
        + (", ".join(f"`{x}`" for x in r["campos_so_b"]) or "(nenhum)"),
        "",
        "## Eventos por tipo",
        "",
        f"| event_type | {a} | {b} |",
        "|---|---:|---:|",
    ]
    for tipo in sorted(set(r["tipos_a"]) | set(r["tipos_b"])):
        md.append(
            f"| {tipo} | {r['tipos_a'].get(tipo, 0)} | {r['tipos_b'].get(tipo, 0)} |"
        )
    return "\n".join(md) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--a", type=Path, required=True, help="eve.json da versao A")
    parser.add_argument("--b", type=Path, required=True, help="eve.json da versao B")
    parser.add_argument("--rotulo-a", default="A")
    parser.add_argument("--rotulo-b", default="B")
    parser.add_argument("--saida", type=Path, required=True, help="diretorio de saida")
    args = parser.parse_args()

    conversor = carregar_conversor()
    linhas_a, tipos_a, campos_a = ler(args.a, conversor)
    linhas_b, tipos_b, campos_b = ler(args.b, conversor)
    resultado = {
        "rotulo_a": args.rotulo_a,
        "rotulo_b": args.rotulo_b,
        "comparacao": comparar(linhas_a, linhas_b, list(conversor.FIELDNAMES)),
        "campos_so_a": sorted(set(campos_a) - set(campos_b)),
        "campos_so_b": sorted(set(campos_b) - set(campos_a)),
        "tipos_a": {str(k): v for k, v in tipos_a.items()},
        "tipos_b": {str(k): v for k, v in tipos_b.items()},
    }
    args.saida.mkdir(parents=True, exist_ok=True)
    (args.saida / "paridade_eve.json").write_text(
        json.dumps(resultado, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (args.saida / "paridade_eve.md").write_text(markdown(resultado), encoding="utf-8")
    print(markdown(resultado))


if __name__ == "__main__":
    main()
