"""Utilitarios compartilhados pelos testes (este arquivo nao contem testes)."""

import importlib.util
import re
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
MIGRACAO_INICIAL = (
    RAIZ / "services" / "postgres" / "migrations" / "001_initial_schema.sql"
)


def carregar_modulo(caminho_relativo, nome):
    """Importa um script que nao esta dentro de um pacote Python."""
    spec = importlib.util.spec_from_file_location(nome, RAIZ / caminho_relativo)
    modulo = importlib.util.module_from_spec(spec)
    sys.modules[nome] = modulo
    spec.loader.exec_module(modulo)
    return modulo


def ler_migracao():
    return MIGRACAO_INICIAL.read_text(encoding="utf-8")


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
