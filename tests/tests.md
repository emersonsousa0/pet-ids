# tests/

Testes do projeto (IDS 21). Usam `unittest` (biblioteca padrao), sem dependencias
extras; o `pytest` tambem os executa.

```bash
make test
# ou
python3 -m unittest discover -s tests -v
```

| Arquivo | O que cobre |
|---|---|
| `test_transforma_eve.py` | eve.json -> CSV de fluxos (features do extrator) |
| `test_transformar_suricata.py` | eve.json -> CSVs de fluxos, alertas e aplicacao |
| `test_manifesto.py` | manifesto da execucao do Suricata (IDS 14) |
| `test_cobertura_pareto.py` | classificacao e cobertura do ranking 80/20 |
| `test_pcap_sintetico.py` | gerador do PCAP pequeno (formato, tamanho, determinismo) |
| `test_esquema_postgres.py` | migracao SQL: analise estatica e, com banco, restricoes reais |
| `test_pipeline_mock.py` | MOCK da integracao: PCAP -> Redis -> inferencia -> alertas -> banco |
| `test_integracao_pipeline_real.py` | integracao REAL, desligada ate os servicos chegarem |

## Variaveis de ambiente

- `TEST_DATABASE_URL`: liga os testes da migracao em PostgreSQL real
  (precisa de `pip install -r requirements-dev.txt`). O CI ja define.
  Local: `docker compose up -d postgres` e
  `TEST_DATABASE_URL=postgresql://ids:ids_dev@localhost:5432/ids`.
- `IDS_INTEGRACAO=1`: liga o teste de integracao real (pendente).

Arquivos que comecam com `_` sao apoio e nao contem testes.
