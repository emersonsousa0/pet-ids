"""Testes das migracoes de services/postgres/migrations (IDS 19 e IDS 20).

Duas camadas:
- estatica: le o SQL e confere tabelas, restricoes, indices e a coerencia com as
  consultas do servico alerts. Roda em qualquer maquina, sem banco.
- com banco real: aplica todas as migracoes em um PostgreSQL (15 ou superior) e
  exercita as restricoes. So roda quando TEST_DATABASE_URL esta definida e o
  psycopg esta instalado.
"""

import os
import re
import unittest
import uuid

from _carregar import (
    RAIZ,
    ler_migracao,
    ler_todas_as_migracoes,
    valores_permitidos_source,
)

try:
    import psycopg
except ImportError:  # o psycopg so e necessario para a camada com banco real
    psycopg = None

MIGRACAO_002 = "002_alerts_score_model_version.sql"
REPOSITORIO_ALERTS = RAIZ / "services" / "alerts" / "alerts_service" / "repository.py"


def sem_comentarios(sql):
    return "\n".join(linha.split("--")[0] for linha in sql.splitlines())


def normalizar(texto):
    return re.sub(r"\s+", " ", texto).strip()


def bloco_da_tabela(sql, tabela):
    achado = re.search(
        rf"CREATE TABLE IF NOT EXISTS {tabela}\s*\((.*?)\n\);", sql, re.DOTALL
    )
    if achado is None:
        raise AssertionError(f"tabela {tabela} nao encontrada na migracao")
    return achado.group(1)


class TestMigracao001Estatica(unittest.TestCase):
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


class TestMigracao002Estatica(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = sem_comentarios(ler_migracao(MIGRACAO_002))
        cls.plano = normalizar(cls.sql)

    def test_nao_cria_tabelas(self):
        self.assertNotIn("CREATE TABLE", self.sql)

    def test_roda_dentro_de_uma_transacao_e_registra_a_versao(self):
        instrucoes = [i.strip() for i in self.sql.split(";") if i.strip()]
        self.assertEqual(instrucoes[0], "BEGIN")
        self.assertEqual(instrucoes[-1], "COMMIT")
        self.assertIn("'002_alerts_score_model_version'", self.sql)
        self.assertRegex(self.sql, r"ON CONFLICT \(version\) DO NOTHING")

    def test_e_idempotente(self):
        self.assertNotRegex(self.sql, r"ADD COLUMN (?!IF NOT EXISTS)")
        self.assertNotRegex(self.sql, r"CREATE (UNIQUE )?INDEX (?!IF NOT EXISTS)")
        self.assertIn("IF NOT EXISTS ( SELECT 1 FROM pg_constraint", self.plano)

    def test_acrescenta_colunas_em_alerts(self):
        self.assertIn("ADD COLUMN IF NOT EXISTS score DOUBLE PRECISION", self.plano)
        self.assertIn(
            "ADD COLUMN IF NOT EXISTS model_version_id BIGINT "
            "REFERENCES model_versions(id) ON DELETE SET NULL",
            self.plano,
        )
        self.assertIn("ADD COLUMN IF NOT EXISTS stream_message_id TEXT", self.plano)

    def test_acrescenta_o_identificador_externo_em_flows(self):
        self.assertIn(
            "ALTER TABLE flows ADD COLUMN IF NOT EXISTS external_flow_id TEXT",
            self.plano,
        )

    def test_alerta_de_ml_exige_modelo_e_score(self):
        self.assertIn("alerts_ml_requires_model", self.sql)
        self.assertIn(
            "CHECK (source <> 'ml' OR "
            "(model_version_id IS NOT NULL AND score IS NOT NULL))",
            self.plano,
        )

    def test_indices_unicos_e_de_apoio(self):
        indices = set(
            re.findall(r"CREATE (?:UNIQUE )?INDEX IF NOT EXISTS (\w+)", self.sql)
        )
        self.assertEqual(
            indices,
            {
                "ux_alerts_source_stream_message",
                "ux_flows_external_flow_id",
                "ux_flows_tuple",
                "idx_alerts_model_version_id",
            },
        )

    def test_indice_da_5_tupla_trata_nulos_como_iguais(self):
        self.assertIn("NULLS NOT DISTINCT", self.sql)


class TestMigracoesCoerentesComOServicoAlerts(unittest.TestCase):
    """As consultas do alerts so funcionam se o esquema tiver o que elas usam."""

    @classmethod
    def setUpClass(cls):
        todas = " ".join(sql for _, sql in ler_todas_as_migracoes())
        cls.esquema = normalizar(sem_comentarios(todas))
        cls.codigo = REPOSITORIO_ALERTS.read_text(encoding="utf-8")

    def colunas_de(self, expressao):
        achado = re.search(expressao, self.codigo, re.DOTALL)
        self.assertIsNotNone(achado, f"nao achei {expressao!r} no repository.py")
        return [c.strip() for c in achado.group(1).split(",")]

    def test_colunas_gravadas_em_alerts_existem(self):
        sql_001 = sem_comentarios(ler_migracao())
        bloco_001 = normalizar(bloco_da_tabela(sql_001, "alerts"))
        colunas = self.colunas_de(r"INSERT INTO alerts \(([^)]*)\)")
        self.assertEqual(len(colunas), 10)
        for coluna in colunas:
            with self.subTest(coluna=coluna):
                existe = f" {coluna} " in f" {bloco_001} " or (
                    f"ADD COLUMN IF NOT EXISTS {coluna} " in self.esquema
                )
                self.assertTrue(existe, f"alerts.{coluna} nao existe nas migracoes")

    def test_colunas_gravadas_em_flows_existem(self):
        sql_001 = sem_comentarios(ler_migracao())
        bloco_001 = normalizar(bloco_da_tabela(sql_001, "flows"))
        colunas = self.colunas_de(r'_FLOW_COLS = "\(([^)]*)\)"')
        colunas.append("external_flow_id")
        for coluna in colunas:
            with self.subTest(coluna=coluna):
                existe = f" {coluna} " in f" {bloco_001} " or (
                    f"ADD COLUMN IF NOT EXISTS {coluna} " in self.esquema
                )
                self.assertTrue(existe, f"flows.{coluna} nao existe nas migracoes")

    def test_alvos_de_on_conflict_batem_com_os_indices_unicos(self):
        pares = [
            (
                "ON flows (external_flow_id) WHERE external_flow_id IS NOT NULL",
                "ON CONFLICT (external_flow_id) WHERE external_flow_id IS NOT NULL",
            ),
            (
                (
                    "ON alerts (source, stream_message_id) "
                    "WHERE stream_message_id IS NOT NULL"
                ),
                (
                    "ON CONFLICT (source, stream_message_id) "
                    "WHERE stream_message_id IS NOT NULL"
                ),
            ),
            (
                (
                    "ON flows (src_ip, src_port, dst_ip, dst_port, protocol, started_at) "
                    "NULLS NOT DISTINCT WHERE external_flow_id IS NULL"
                ),
                (
                    "ON CONFLICT (src_ip, src_port, dst_ip, dst_port, protocol, "
                    "started_at) WHERE external_flow_id IS NULL"
                ),
            ),
            (
                "UNIQUE (model_name, version)",
                "ON CONFLICT (model_name, version)",
            ),
            (
                "stream_message_id TEXT NOT NULL UNIQUE",
                "ON CONFLICT (stream_message_id) DO NOTHING",
            ),
        ]
        codigo = normalizar(self.codigo)
        for no_esquema, no_codigo in pares:
            with self.subTest(indice=no_esquema):
                self.assertIn(no_esquema, self.esquema)
                self.assertIn(no_codigo, codigo)


@unittest.skipUnless(
    os.environ.get("TEST_DATABASE_URL") and psycopg is not None,
    "defina TEST_DATABASE_URL e instale o psycopg (requirements-dev.txt)",
)
class TestMigracoesNoPostgres(unittest.TestCase):
    def aplicar_migracoes(self):
        for _, sql in ler_todas_as_migracoes():
            self.conexao.execute(sql)

    def setUp(self):
        self.esquema = f"teste_{uuid.uuid4().hex[:12]}"
        self.conexao = psycopg.connect(os.environ["TEST_DATABASE_URL"], autocommit=True)
        self.addCleanup(self.conexao.close)
        self.conexao.execute(f"CREATE SCHEMA {self.esquema}")
        self.addCleanup(
            lambda: self.conexao.execute(f"DROP SCHEMA {self.esquema} CASCADE")
        )
        self.conexao.execute(f"SET search_path TO {self.esquema}")
        self.aplicar_migracoes()

    def contar(self, tabela):
        return self.conexao.execute(f"SELECT count(*) FROM {tabela}").fetchone()[0]

    def inserir_fluxo(self, externo=None):
        return self.conexao.execute(
            "INSERT INTO flows (src_ip, dst_ip, external_flow_id) "
            "VALUES ('192.168.56.102', '192.168.56.101', %s) RETURNING id",
            (externo,),
        ).fetchone()[0]

    def inserir_modelo(self):
        return self.conexao.execute(
            "INSERT INTO model_versions (model_name, version) "
            "VALUES ('rf', '1') RETURNING id"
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
            nomes,
            {
                "flows",
                "alerts",
                "model_versions",
                "ml_predictions",
                "schema_migrations",
            },
        )

    def test_aplicar_duas_vezes_nao_duplica_as_versoes(self):
        self.aplicar_migracoes()
        versoes = [
            linha[0]
            for linha in self.conexao.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            )
        ]
        # cada migracao registra o proprio nome; a lista vem dos arquivos .sql
        esperadas = [
            nome.removesuffix(".sql") for nome, _ in ler_todas_as_migracoes()
        ]
        self.assertEqual(versoes, esperadas)

    def test_aceita_alerta_de_regra_sem_modelo_e_de_ml_com_modelo_e_score(self):
        fluxo, modelo = self.inserir_fluxo(), self.inserir_modelo()
        self.conexao.execute(
            "INSERT INTO alerts (flow_id, source) VALUES (%s, 'suricata')", (fluxo,)
        )
        self.conexao.execute(
            "INSERT INTO alerts (flow_id, source, score, model_version_id) "
            "VALUES (%s, 'ml', 0.93, %s)",
            (fluxo, modelo),
        )
        self.assertEqual(self.contar("alerts"), 2)

    def test_rejeita_alerta_de_ml_sem_modelo_ou_sem_score(self):
        modelo = self.inserir_modelo()
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.conexao.execute("INSERT INTO alerts (source) VALUES ('ml')")
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.conexao.execute(
                "INSERT INTO alerts (source, score) VALUES ('ml', 0.9)"
            )
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.conexao.execute(
                "INSERT INTO alerts (source, model_version_id) VALUES ('ml', %s)",
                (modelo,),
            )

    def test_rejeita_origem_fora_da_lista(self):
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.conexao.execute("INSERT INTO alerts (source) VALUES ('regra')")

    def test_mensagem_do_stream_nao_duplica_o_alerta(self):
        comando = (
            "INSERT INTO alerts (source, stream_message_id) VALUES ('suricata', %s)"
        )
        self.conexao.execute(comando, ("1-0",))
        with self.assertRaises(psycopg.errors.UniqueViolation):
            self.conexao.execute(comando, ("1-0",))

    def test_alertas_sem_identificador_de_mensagem_nao_colidem(self):
        for _ in range(2):
            self.conexao.execute("INSERT INTO alerts (source) VALUES ('suricata')")
        self.assertEqual(self.contar("alerts"), 2)

    def test_flow_id_do_suricata_e_unico(self):
        self.inserir_fluxo(externo="1234")
        with self.assertRaises(psycopg.errors.UniqueViolation):
            self.inserir_fluxo(externo="1234")

    def test_fluxos_sem_flow_id_podem_se_repetir_com_ips_diferentes(self):
        self.conexao.execute(
            "INSERT INTO flows (src_ip, src_port, dst_ip, dst_port, protocol) "
            "VALUES ('10.0.0.1', 1, '10.0.0.2', 2, 'TCP'), "
            "('10.0.0.3', 1, '10.0.0.2', 2, 'TCP')"
        )
        self.assertEqual(self.contar("flows"), 2)

    def test_mesma_5_tupla_sem_flow_id_e_sem_inicio_e_rejeitada(self):
        comando = (
            "INSERT INTO flows (src_ip, src_port, dst_ip, dst_port, protocol) "
            "VALUES ('10.0.0.1', 1, '10.0.0.2', 2, 'TCP')"
        )
        self.conexao.execute(comando)
        with self.assertRaises(psycopg.errors.UniqueViolation):
            self.conexao.execute(comando)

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
            "INSERT INTO alerts (flow_id, source) VALUES (%s, 'suricata')", (fluxo,)
        )
        self.conexao.execute("DELETE FROM flows WHERE id = %s", (fluxo,))
        restante = self.conexao.execute("SELECT flow_id FROM alerts").fetchone()
        self.assertEqual(restante, (None,))

    def test_versao_de_modelo_duplicada_e_rejeitada(self):
        self.inserir_modelo()
        with self.assertRaises(psycopg.errors.UniqueViolation):
            self.inserir_modelo()


if __name__ == "__main__":
    unittest.main()
