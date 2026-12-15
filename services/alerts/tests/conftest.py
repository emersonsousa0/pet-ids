import os
import pathlib

import psycopg
import pytest

MIGRATIONS = pathlib.Path(__file__).resolve().parents[2] / "postgres" / "migrations"
DSN = os.environ.get("TEST_DATABASE_URL")


@pytest.fixture
def conn():
    """Banco real (PostgreSQL 15+). Pulado se TEST_DATABASE_URL nao estiver definida."""
    if not DSN:
        pytest.skip("defina TEST_DATABASE_URL para rodar os testes com banco")
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
        for f in sorted(MIGRATIONS.glob("*.sql")):
            c.execute(f.read_text(encoding="utf-8"))
        yield c
