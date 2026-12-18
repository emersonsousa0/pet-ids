"""Testes da migracao services/postgres/migrations/001_initial_schema.sql (IDS 19).

Duas camadas:
- estatica: le o SQL e confere tabelas, restricoes e indices. Roda em qualquer
  maquina, sem banco.
- com banco real: aplica a migracao em um PostgreSQL e exercita as restricoes.
  So roda quando TEST_DATABASE_URL esta definida e o psycopg esta instalado.
"""

import os
import re
import unittest
import uuid

from _carregar import ler_migracao, valores_permitidos_source

try:
    import psycopg
except ImportError:  # o psycopg so e necessario para a camada com banco real
    psycopg = None


def sem_comentarios(sql):
    return "\n".join(linha.split("--")[0] for linha in sql.splitlines())


def bloco_da_tabela(sql, tabela):
    achado = re.search(
        rf"CREATE TABLE IF NOT EXISTS {tabela}\s*\((.*?)\n\);", sql, re.DOTALL
    )
    if achado is None:
        raise AssertionError(f"tabela {tabela} nao encontrada na migracao")
    return achado.group(1)


class TestMigracaoEstatica(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = sem_comentarios(ler_migracao())

    def test_cria_as_quatro_tabelas_esperadas(self):
        tabelas = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", self.sql))
        self.assertEqual(
            tabelas, {"flows", "alerts", "model_versions", "schema_migrations"}
        )

    def test_e_idempotente(self):
        self.assertNotRegex(self.sql, r"CREATE TABLE (?!IF NOT EXISTS)")
        self.assertNotRegex(self.sql, r"CREATE INDEX (?!IF NOT EXISTS)")
        self.assertRegex(self.sql, r"ON CONFLICT \(version\) DO NOTHING")

    def test_roda_dentro_de_uma_transacao(self):
        instrucoes = [i.strip() for i in self.sql.split(";") if i.strip()]
        self.assertEqual(instrucoes[0], "BEGIN")
        self.assertEqual(instrucoes[-1], "COMMIT")

    def test_registra_a_propria_versao(self):
        self.assertIn("'001_initial_schema'", self.sql)

    def test_origem_do_alerta_e_restrita(self):
        self.assertEqual(valores_permitidos_source(), {"suricata", "ml"})

    def test_alerta_aponta_para_fluxo_e_nao_bloqueia_remocao(self):
        bloco = bloco_da_tabela(self.sql, "alerts")
        self.assertRegex(
            bloco, r"flow_id BIGINT REFERENCES flows\(id\) ON DELETE SET NULL"
        )

    def test_portas_limitadas_a_16_bits(self):
        bloco = bloco_da_tabela(self.sql, "flows")
        self.assertEqual(bloco.count("BETWEEN 0 AND 65535"), 2)

    def test_fim_do_fluxo_nao_pode_ser_anterior_ao_inicio(self):
        bloco = bloco_da_tabela(self.sql, "flows")
        self.assertIn("ended_at >= started_at", bloco)

    def test_versao_do_modelo_e_unica_por_nome(self):
        bloco = bloco_da_tabela(self.sql, "model_versions")
        self.assertIn("UNIQUE (model_name, version)", bloco)

    def test_indices_esperados(self):
        indices = set(re.findall(r"CREATE INDEX IF NOT EXISTS (\w+)", self.sql))
        self.assertEqual(
            indices,
            {
                "idx_flows_started_at",
                "idx_alerts_flow_id",
                "idx_alerts_occurred_at",
                "idx_alerts_source",
            },
        )


@unittest.skipUnless(
    os.environ.get("TEST_DATABASE_URL") and psycopg is not None,
    "defina TEST_DATABASE_URL e instale o psycopg (requirements-dev.txt)",
)
class TestMigracaoNoPostgres(unittest.TestCase):
    def setUp(self):
        self.esquema = f"teste_{uuid.uuid4().hex[:12]}"
        self.conexao = psycopg.connect(os.environ["TEST_DATABASE_URL"], autocommit=True)
        self.addCleanup(self.conexao.close)
        self.conexao.execute(f"CREATE SCHEMA {self.esquema}")
        self.addCleanup(
            lambda: self.conexao.execute(f"DROP SCHEMA {self.esquema} CASCADE")
        )
        self.conexao.execute(f"SET search_path TO {self.esquema}")
        self.conexao.execute(ler_migracao())

    def contar(self, tabela):
        return self.conexao.execute(f"SELECT count(*) FROM {tabela}").fetchone()[0]

    def inserir_fluxo(self):
        return self.conexao.execute(
            "INSERT INTO flows (src_ip, dst_ip) "
            "VALUES ('192.168.56.102', '192.168.56.101') RETURNING id"
        ).fetchone()[0]

    def test_tabelas_criadas(self):
        nomes = {
            linha[0]
            for linha in self.conexao.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = %s",
                (self.esquema,),
            )
        }
        self.assertEqual(
            nomes, {"flows", "alerts", "model_versions", "schema_migrations"}
        )

    def test_aplicar_duas_vezes_nao_duplica_a_versao(self):
        self.conexao.execute(ler_migracao())
        self.assertEqual(self.contar("schema_migrations"), 1)

    def test_aceita_alertas_de_suricata_e_ml(self):
        fluxo = self.inserir_fluxo()
        for origem in ("suricata", "ml"):
            self.conexao.execute(
                "INSERT INTO alerts (flow_id, source) VALUES (%s, %s)", (fluxo, origem)
            )
        self.assertEqual(self.contar("alerts"), 2)

    def test_rejeita_origem_fora_da_lista(self):
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.conexao.execute("INSERT INTO alerts (source) VALUES ('regra')")

    def test_rejeita_porta_invalida(self):
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.conexao.execute("INSERT INTO flows (src_port) VALUES (70000)")

    def test_rejeita_fim_anterior_ao_inicio(self):
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.conexao.execute(
                "INSERT INTO flows (started_at, ended_at) "
                "VALUES ('2026-01-01 10:00+00', '2026-01-01 09:00+00')"
            )

    def test_remover_fluxo_mantem_o_alerta_sem_vinculo(self):
        fluxo = self.inserir_fluxo()
        self.conexao.execute(
            "INSERT INTO alerts (flow_id, source) VALUES (%s, 'ml')", (fluxo,)
        )
        self.conexao.execute("DELETE FROM flows WHERE id = %s", (fluxo,))
        restante = self.conexao.execute("SELECT flow_id FROM alerts").fetchone()
        self.assertEqual(restante, (None,))

    def test_versao_de_modelo_duplicada_e_rejeitada(self):
        comando = "INSERT INTO model_versions (model_name, version) VALUES ('rf', '1')"
        self.conexao.execute(comando)
        with self.assertRaises(psycopg.errors.UniqueViolation):
            self.conexao.execute(comando)


if __name__ == "__main__":
    unittest.main()
