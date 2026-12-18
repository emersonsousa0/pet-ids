"""Teste de integracao REAL (IDS 21): PCAP pequeno ate os alertas no banco.

PENDENTE. Depende dos servicos que ainda nao estao na main:
SCRUM-29 (capture), SCRUM-30 (inference), SCRUM-31 (Suricata -> Redis),
SCRUM-32 (esquema do banco) e SCRUM-33 (alerts).

Fica desligado por padrao. Quando os servicos chegarem:
1. complete test_pcap_pequeno_termina_com_alertas_de_regra_e_ml_no_banco
   seguindo o roteiro do mock (test_pipeline_mock.py);
2. no CI, suba Postgres, Redis e os servicos e defina IDS_INTEGRACAO=1.
"""

import os
import unittest

from _carregar import RAIZ

SERVICOS = ("capture", "inference", "alerts", "suricata", "postgres")


@unittest.skipUnless(
    os.environ.get("IDS_INTEGRACAO") == "1",
    "Pendente: depende de SCRUM-29, 30, 31, 32 e 33 (defina IDS_INTEGRACAO=1)",
)
class TestIntegracaoPipelineReal(unittest.TestCase):
    def test_servicos_do_pipeline_estao_no_repositorio(self):
        sem_codigo = [
            servico
            for servico in SERVICOS
            if not any((RAIZ / "services" / servico).rglob("*.py"))
            and not any((RAIZ / "services" / servico).rglob("*.sql"))
        ]
        self.assertEqual(sem_codigo, [], f"servicos ainda sem codigo: {sem_codigo}")

    def test_pcap_pequeno_termina_com_alertas_de_regra_e_ml_no_banco(self):
        # Roteiro (mesmo do mock):
        # 1. gerar o PCAP com lab/gera_pcap_sintetico.py;
        # 2. subir Postgres e Redis (docker compose) e aplicar a migracao;
        # 3. executar captura, Suricata, inferencia e alertas sobre o PCAP;
        # 4. consultar o banco e exigir alertas com source "suricata" e "ml",
        #    vinculados a fluxos, com a versao do modelo nos alertas de ML.
        self.fail("Teste real ainda nao implementado: aguardando os servicos.")


if __name__ == "__main__":
    unittest.main()
