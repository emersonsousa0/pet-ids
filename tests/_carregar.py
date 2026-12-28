"""Utilitarios compartilhados pelos testes (este arquivo nao contem testes)."""

import importlib.util
import re
import sys
from pathlib import Path
from unittest import mock

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))  # permite `import services.capture...`
MIGRACOES = RAIZ / "services" / "postgres" / "migrations"


def carregar_modulo(caminho_relativo, nome):
    """Importa um script que nao esta dentro de um pacote Python."""
    spec = importlib.util.spec_from_file_location(nome, RAIZ / caminho_relativo)
    modulo = importlib.util.module_from_spec(spec)
    sys.modules[nome] = modulo
    spec.loader.exec_module(modulo)
    return modulo


def ler_migracao(nome="001_initial_schema.sql"):
    return (MIGRACOES / nome).read_text(encoding="utf-8")


def ler_todas_as_migracoes():
    """Devolve [(nome, sql)] na ordem em que o banco deve aplica-las."""
    return [
        (arquivo.name, arquivo.read_text(encoding="utf-8"))
        for arquivo in sorted(MIGRACOES.glob("*.sql"))
    ]


def valores_permitidos_source():
    """Le, da propria migracao, os valores aceitos em alerts.source."""
    padrao = (
        r"source\s+TEXT\s+NOT\s+NULL\s+CHECK\s*"
        r"\(\s*source\s+IN\s*\(([^)]*)\)\s*\)"
    )
    achado = re.search(padrao, ler_migracao(), re.IGNORECASE)
    if achado is None:
        raise AssertionError("CHECK de alerts.source nao encontrado na migracao")
    return set(re.findall(r"'([^']+)'", achado.group(1)))


def tem_modulo(nome):
    """True se o pacote esta instalado de verdade (o substituto nao conta)."""
    if isinstance(sys.modules.get(nome), mock.MagicMock):
        return False
    try:
        return importlib.util.find_spec(nome) is not None
    except (ImportError, ValueError):
        return False


def garantir_redis():
    """Usa o redis-py se estiver instalado; senao, um substituto so para importar.

    O capture faz `import redis` no topo do modulo. Os testes passam um cliente
    falso para as funcoes, entao o substituto basta onde o redis-py nao existe.
    """
    try:
        import redis  # noqa: F401
    except ImportError:
        sys.modules["redis"] = mock.MagicMock()
