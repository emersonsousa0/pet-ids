# tests/

Testes do projeto (IDS 21). Usam `unittest` (biblioteca padrao); o `pytest` tambem
os executa. Cada servico mantem seus testes proprios ao lado do codigo; esta pasta
cobre os scripts, os contratos entre servicos e o pipeline inteiro.

```bash
pip install -r requirements-dev.txt        # opcional: liga os testes que precisam de pacotes
make test                                   # ou: python3 -m unittest discover -s tests -v
```

Sem as dependencias, os testes que precisam delas sao **pulados** com o motivo
(`-v` mostra). Os demais rodam so com a biblioteca padrao.

| Arquivo | O que cobre | Precisa de |
|---|---|---|
| `test_transforma_eve.py` | eve.json para CSV de fluxos (features do extrator) | nada |
| `test_transformar_suricata.py` | eve.json para CSVs de fluxos, alertas e aplicacao | nada |
| `test_manifesto.py` | manifesto da execucao do Suricata (IDS 14) | nada |
| `test_cobertura_pareto.py` | classificacao e cobertura do ranking 80/20 | nada |
| `test_pcap_sintetico.py` | gerador do PCAP do laboratorio | nada |
| `test_pcap_para_eve.py` | PCAP pequeno e estagio simulado do Suricata | nada |
| `test_capture_stream.py` | servico capture (IDS 16) | nada (usa um substituto do redis-py) |
| `test_inference_service.py` | servico de inferencia (IDS 17) | pydantic |
| `test_contratos_entre_servicos.py` | saida de cada servico aceita pelo proximo | pydantic |
| `test_esquema_postgres.py` | migracoes 001 e 002: analise estatica e, com banco, restricoes reais | `TEST_DATABASE_URL` + psycopg (so a parte com banco) |
| `test_integracao_pipeline_real.py` | PCAP pequeno ate os alertas no banco, com o codigo real dos servicos | `TEST_DATABASE_URL`, pydantic, redis, fakeredis, psycopg, Python 3.11+ |

`_carregar.py` e `_pcap_para_eve.py` sao apoio e nao contem testes.

## Variaveis de ambiente

- `TEST_DATABASE_URL`: PostgreSQL 15+ para os testes de migracao e de integracao
  (cada teste cria e apaga um esquema proprio, sem tocar no `public`). O CI ja define.
  Local: `docker compose up -d postgres` e
  `TEST_DATABASE_URL=postgresql://ids:ids_dev@localhost:5432/ids`.
- `IDS_EVE`: caminho de um `eve.json` de uma execucao real do Suricata (por exemplo
  `data/suricata/sintetico_pareto-laboratorio/eve.json`). O teste de integracao o usa
  no lugar do eve.json simulado e desliga as contagens exatas do cenario simulado.

## Sobre o teste de integracao

Real: capture, publicador do Suricata, inference, alerts, migracoes e PostgreSQL.
Simulado: o Suricata (`_pcap_para_eve.py` le o PCAP e aplica duas regras de teste,
sid 9100001 e 9100002), o Redis (`fakeredis`) e o modelo (regra sobre as features).
