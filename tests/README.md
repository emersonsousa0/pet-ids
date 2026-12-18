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
  (precisa de `pip install -r requirements.txt`). O CI ja define.
  Local: `docker compose up -d postgres` e
  `TEST_DATABASE_URL=postgresql://ids:ids_dev@localhost:5432/ids`.
- `IDS_INTEGRACAO=1`: liga o teste de integracao real (pendente).

Arquivos que comecam com `_` sao apoio e nao contem testes.

---

## Descricao detalhada por arquivo e funcoes

### Arquivos de apoio

#### `_carregar.py`
Utilitarios compartilhados para carregar scripts que estao fora de pacotes Python e ler a migracao SQL:
- `carregar_modulo(caminho_relativo, nome)`: importa dinamicamente um script do repositorio pelo caminho relativo a raiz.
- `ler_migracao()`: le o conteudo de `services/postgres/migrations/001_initial_schema.sql`.
- `valores_permitidos_source()`: extrai da propria migracao os valores aceitos pela constraint `CHECK` de `alerts.source` (`{"suricata", "ml"}`).

#### `_pipeline_mock.py`
Simula o pipeline completo (`PCAP -> captura -> Redis Streams -> inferencia -> alertas -> PostgreSQL`) enquanto os servicos reais nao estao na `main`:
- `evento_flow(...)` / `evento_alerta(...)` / `escrever_eve(destino)`: geram eventos sinteticos no formato `eve.json` do Suricata.
- `RedisFalso` / `BancoFalso`: simulam streams do Redis (armazenando apenas strings) e tabelas/constraints do PostgreSQL.
- `validar_fluxo(campos)` / `classificar_fluxo(campos, limiar)`: validam campos numericos do fluxo e simulam a classificacao de ML.
- `executar_pipeline(eve_path, ...)`: orquestra captura, publicacao nos streams, inferencia e gravacao de alertas no banco falso.

---

### Arquivos de teste

#### `test_transforma_eve.py`
Testa `scripts/transforma_eve.py` (conversao de `eve.json` para CSV de fluxos):
- **`TestParseIsoSeconds`**:
  - `test_formato_do_suricata_com_fracao`: valida parsing de timestamp ISO com microssegundos.
  - `test_formato_sem_fracao`: valida parsing de timestamp ISO sem fracao de segundos.
  - `test_fuso_com_dois_pontos`: valida parsing de fuso horario no formato `+00:00`.
  - `test_valores_invalidos_retornam_none`: garante retorno `None` para entradas vazias ou invalidas.
- **`TestSafeIntEDiv`**:
  - `test_safe_int_converte_e_usa_padrao`: testa conversao segura para inteiro com valor padrao em falhas.
  - `test_safe_div`: testa divisao segura evitando erro de divisao por zero.
- **`TestBuildRow`**:
  - `test_colunas_seguem_a_ordem_do_contrato_do_extrator`: verifica se as colunas geradas seguem exatamente `FIELDNAMES`.
  - `test_mapeia_identificacao_do_fluxo`: valida mapeamento de IPs, portas e protocolo.
  - `test_calcula_duracao_cargas_e_tamanhos_medios`: valida calculo de `dur`, `sload`, `dload`, `smeansz` e `dmeansz`.
  - `test_nao_forja_rotulo`: garante que o extrator nao cria rotulos artificiais (`label` vazio).
  - `test_evento_sem_bloco_flow_usa_zeros`: testa preenchimento com zeros quando o bloco `flow` esta ausente.
  - `test_fim_antes_do_inicio_nao_gera_duracao_negativa`: garante duracao minima zero se `end < start`.
  - `test_duracao_zero_zera_as_cargas`: garante cargas zeradas quando a duracao e zero.
  - `test_sem_pacotes_zera_tamanho_medio`: garante tamanho medio zero quando nao ha pacotes.
  - `test_is_sm_ips_ports`: valida a flag `is_sm_ips_ports` quando origem e destino coincidem.
- **`TestTransformEve`**:
  - `test_grava_somente_eventos_flow_e_conta_json_invalido`: filtra apenas eventos `flow` e contabiliza linhas JSON invalidas.
  - `test_arquivo_sem_fluxos_gera_apenas_cabecalho`: garante geracao de CSV apenas com cabecalho quando nao ha fluxos.

#### `test_transformar_suricata.py`
Testa `scripts/transformar_suricata.py` (geracao dos CSVs de fluxos, alertas, aplicacao e resumo):
- **`TestFuncoesAuxiliares`**:
  - `test_calcular_duracao`: valida calculo de duracao entre `start` e `end`.
  - `test_duracao_nunca_e_negativa`: garante que duracoes negativas sejam normalizadas para zero.
  - `test_duracao_aceita_fuso_sem_dois_pontos_do_suricata`: valida parsing de fuso horario sem dois-pontos (`+0000`).
  - `test_duracao_invalida_retorna_none`: garante retorno `None` para timestamps invalidos.
  - `test_numero`: testa conversao numerica segura.
- **`TestTransformar`**:
  - `test_gera_os_quatro_csvs`: valida a criacao dos quatro CSVs esperados a partir de um `eve.json`.
  - `test_fluxo_sem_duracao_deixa_cargas_vazias`: garante que fluxos sem duracao deixam campos de carga vazios.
  - `test_arquivo_inexistente_avisa_e_nao_gera_csv`: verifica aviso e nao geracao de CSV quando o arquivo de entrada nao existe.

#### `test_manifesto.py`
Testa `services/suricata/manifesto.py` (geracao do manifesto de execucao do Suricata):
- **`TestSha256`**:
  - `test_hash_conhecido`: valida calculo SHA-256 com hash conhecido.
  - `test_arquivo_maior_que_um_bloco`: testa leitura em blocos para arquivos maiores que o buffer.
  - `test_arquivo_inexistente_retorna_none`: garante retorno `None` quando o arquivo nao existe.
- **`TestSaidaComando`**:
  - `test_captura_a_saida_padrao`: valida captura de `stdout` de comando executado.
  - `test_comando_inexistente_retorna_vazio`: garante retorno vazio se o comando nao existir.
- **`TestBuildInfo`**:
  - `test_extrai_versao_e_features`: testa extracao de versao e features da saida do Suricata.
  - `test_sem_suricata_instalado`: valida comportamento quando o binario do Suricata nao esta disponivel.
- **`TestResumoEve`**:
  - `test_conta_eventos_e_regras_do_ultimo_stats`: valida contagem de eventos e regras a partir do ultimo bloco `stats` do `eve.json`.
  - `test_eve_inexistente_retorna_resumo_vazio`: garante resumo vazio quando `eve.json` nao existe.
- **`TestMain`**:
  - `test_registra_hashes_versoes_e_contagens`: valida o fluxo principal gravando hashes, versoes e contagens no manifesto.
  - `test_sem_arquivo_de_lock_grava_lock_vazio`: garante gravacao de lock vazio quando o arquivo de lock nao existe.

#### `test_cobertura_pareto.py`
Testa `services/suricata/cobertura_pareto.py` (classificacao e cobertura do ranking 80/20):
- **`TestClassificacao`**: valida o mapeamento de fluxos/alertas para as categorias do ranking Pareto.
- **`TestLeitura`**: testa leitura de cenarios e eventos de `eve.json` em diretorio temporario.
- **`TestCategoriaDoAlerta`**: valida a identificacao da categoria de ataque a partir dos metadados do alerta.
- **`TestEstadoReferencias`**: verifica validacao de referencias e estados esperados.
- **`TestCalcular`**: testa o calculo consolidado de cobertura Pareto (taxas e totais).

#### `test_pcap_sintetico.py`
Testa `lab/gera_pcap_sintetico.py` (gerador deterministico do PCAP pequeno):
- `test_cabecalho_pcap_classico_ethernet`: valida magic number (`0xA1B2C3D4`), versao (2.4) e enlace Ethernet (1).
- `test_total_de_pacotes_confere_com_o_arquivo_de_cenarios`: confere contagem de pacotes com `.cenarios.json`.
- `test_e_pequeno_o_bastante_para_o_ci`: garante tamanho abaixo de 5 MiB.
- `test_saida_e_deterministica`: garante que duas execucoes geram bytes identicos.
- `test_todo_cenario_tem_pacotes_e_tempo_crescente`: valida que cada cenario tem pacotes > 0 e timestamps em ordem crescente.
- `test_categorias_pertencem_ao_ranking_pareto`: garante que todas as categorias geradas existem no ranking Pareto.
- `test_cobre_as_tres_categorias_prioritarias_80_20`: garante cobertura das tres categorias prioritarias 80/20.

#### `test_esquema_postgres.py`
Testa `services/postgres/migrations/001_initial_schema.sql` em duas camadas:
- **`TestMigracaoEstatica`** (roda sem banco):
  - `test_cria_as_quatro_tabelas_esperadas`: confere `flows`, `alerts`, `model_versions` e `schema_migrations`.
  - `test_e_idempotente`: verifica uso de `IF NOT EXISTS` e `ON CONFLICT (version) DO NOTHING`.
  - `test_roda_dentro_de_uma_transacao`: valida `BEGIN` no inicio e `COMMIT` no fim.
  - `test_registra_a_propria_versao`: confere registro de `'001_initial_schema'`.
  - `test_origem_do_alerta_e_restrita`: valida constraint `alerts.source IN ('suricata', 'ml')`.
  - `test_alerta_aponta_para_fluxo_e_nao_bloqueia_remocao`: confere `ON DELETE SET NULL` em `alerts.flow_id`.
  - `test_portas_limitadas_a_16_bits`: confere `BETWEEN 0 AND 65535` para portas de origem e destino.
  - `test_fim_do_fluxo_nao_pode_ser_anterior_ao_inicio`: confere `ended_at >= started_at`.
  - `test_versao_do_modelo_e_unica_por_nome`: confere `UNIQUE (model_name, version)`.
  - `test_indices_esperados`: confere os 4 indices definidos na migracao.
- **`TestMigracaoNoPostgres`** (roda quando `TEST_DATABASE_URL` esta definida e `psycopg` instalado):
  - Executa a migracao em um schema temporario no PostgreSQL real e testa rejeicao de `source` invalido, portas fora de 16 bits, `ended_at < started_at`, `ON DELETE SET NULL` e unicidade de `model_versions`.

#### `test_pipeline_mock.py`
Testa o contrato ponta a ponta usando `_pipeline_mock.py`:
- **`TestEntradaDoPipeline`**:
  - `test_pcap_pequeno_e_gerado_pelo_laboratorio`: valida geracao de PCAP pequeno via `gera_pcap_sintetico.py`.
- **`TestCriterioDeAceitacao`**:
  - `test_termina_com_alertas_de_regra_e_de_ml_no_banco`: exige alertas `"suricata"` e `"ml"` gravados ao final.
  - `test_origens_gravadas_sao_as_aceitas_pelo_banco`: garante que todas as origens respeitam a migracao SQL.
  - `test_traducao_de_origem_cobre_apenas_valores_do_banco`: valida `MAPA_ORIGEM` contra a constraint do banco.
- **`TestContratoDosStreams`**:
  - `test_captura_publica_um_registro_por_fluxo_com_as_colunas_do_extrator`: valida colunas do extrator e `flow_id_eve` no stream.
  - `test_redis_guarda_somente_texto`: garante que todos os valores nos streams sao `str`.
  - `test_alerta_de_regra_chega_ao_stream_com_source_regra`: valida `source="regra"` no stream de regras.
- **`TestAlertasDeMl`**:
  - `test_somente_fluxos_suspeitos_geram_alerta_de_ml`: valida que apenas fluxos suspeitos geram alerta de ML.
  - `test_alerta_de_ml_registra_score_limiar_e_versao_do_modelo`: confere metadados de score, limiar e versao do modelo.
  - `test_limiar_alto_suprime_alertas_de_ml_mas_nao_os_de_regra`: garante que limiar alto suprime apenas alertas de ML.
- **`TestVinculoComFluxos`**:
  - `test_alertas_apontam_para_fluxos_gravados`: valida FK `flow_id` apontando para fluxos existentes.
  - `test_alerta_de_regra_com_fluxo_desconhecido_fica_sem_vinculo`: garante `flow_id=None` quando o fluxo nao existe.
  - `test_banco_falso_reproduz_as_restricoes_da_migracao`: valida que o banco falso aplica as mesmas restricoes do SQL.
- **`TestFluxoInvalido`**:
  - `test_fluxo_invalido_e_rejeitado_e_registrado`: garante rejeicao e registro de fluxo invalido.
  - `test_valores_negativos_ou_nao_numericos_sao_rejeitados`: testa rejeicao de valores negativos ou nao numericos.

#### `test_integracao_pipeline_real.py`
Esqueleto do teste de integracao real (pendente, pulado por padrao salvo se `IDS_INTEGRACAO=1`):
- `test_servicos_do_pipeline_estao_no_repositorio`: verifica se `capture`, `inference`, `alerts`, `suricata` e `postgres` possuem codigo.
- `test_pcap_pequeno_termina_com_alertas_de_regra_e_ml_no_banco`: roteiro do teste ponta a ponta real (aguardando implementacao dos servicos).
