# Guia da suíte de testes (IDS 21)

Este guia explica, arquivo por arquivo e teste por teste, o que a suíte de **198 testes** verifica e por quê, e termina com o passo a passo do teste de integração.

## 1. Como ler este guia

- Cada **arquivo** `test_*.py` testa uma peça do projeto. Dentro dele, cada **classe** agrupa testes de uma mesma função.
- O nome de cada teste (depois do prefixo `test_`) já diz o que ele garante. Nas tabelas, o prefixo foi omitido.
- Alguns testes repetem o mesmo teste com várias entradas (`subTest`). Eles contam como **um** teste no total, mas verificam vários casos.
- Quase todo teste cria seus arquivos em uma pasta temporária e a apaga no fim. Nenhum arquivo do projeto é alterado.
- Alguns testes dependem de algo externo e se **pulam sozinhos**, com o motivo:
  - **pydantic**: inferência e contratos (40 testes);
  - **banco**: migrações com PostgreSQL real (14) e integração (15), mais os 3 testes de nomes de stream, que precisam de pacotes (`redis`, `fakeredis`, `psycopg`).

### Mapa da suíte

| Arquivo | O que testa | Testes |
| --- | --- | --- |
| `test_transforma_eve.py` | `scripts/transforma_eve.py` | 17 |
| `test_transformar_suricata.py` | `scripts/transformar_suricata.py` | 8 |
| `test_manifesto.py` | `services/suricata/manifesto.py` | 11 |
| `test_cobertura_pareto.py` | `services/suricata/cobertura_pareto.py` | 18 |
| `test_pcap_sintetico.py` | `lab/gera_pcap_sintetico.py` | 7 |
| `test_pcap_para_eve.py` | `tests/_pcap_para_eve.py` | 10 |
| `test_capture_stream.py` | `services/capture/capture_stream.py` | 34 |
| `test_inference_service.py` | `services/inference` | 30 |
| `test_contratos_entre_servicos.py` | saída de um serviço aceita pelo próximo | 10 |
| `test_esquema_postgres.py` | migrações 001 e 002 | 35 |
| `test_integracao_pipeline_real.py` | do PCAP ao banco | 18 |
| **Total** |  | **198** |

## 2. Arquivos de apoio (não contêm testes)

### `tests/_carregar.py`

| Função | Para quê |
| --- | --- |
| `RAIZ` | Caminho da raiz do repositório. Também é colocada no `sys.path`, para os testes poderem fazer `import services.capture...`. |
| `carregar_modulo(caminho, nome)` | Importa um script que não está dentro de um pacote Python (por exemplo `scripts/transforma_eve.py`), sem alterar o código dos colegas. |
| `ler_migracao(nome)` e `ler_todas_as_migracoes()` | Leem os arquivos `.sql` de `services/postgres/migrations`, um ou todos em ordem. |
| `valores_permitidos_source()` | Lê da própria migração 001 os valores aceitos em `alerts.source` (`suricata` e `ml`). |
| `tem_modulo(nome)` | Diz se um pacote está instalado de verdade. É assim que os testes decidem se se pulam. |
| `garantir_redis()` | Se o `redis-py` não estiver instalado, coloca um substituto só para o módulo de captura poder ser importado. |

### `tests/_pcap_para_eve.py`: o «Suricata simulado»

O Suricata de verdade não roda nos testes (precisa de Docker e baixa regras da internet). Este módulo mantém o **PCAP como entrada** do teste de integração:

1. `gerar_pcap_pequeno(gerador, destino)` monta um PCAP de **336 pacotes** com as classes do gerador do laboratório. Cenários: **ping flood** (150 requisições sem resposta), **ping normal** (3 requisições e 3 respostas para outro host), **varredura SYN** de 25 portas (cada uma responde RST), **inundação UDP** (120 datagramas sem resposta) e uma **sessão web** normal.
2. `ler_pcap` e `analisar_quadro` leem o arquivo (pcap clássico, Ethernet + IPv4) e extraem protocolo, IPs, portas e flags TCP.
3. `montar_fluxos` agrupa os pacotes em **fluxos bidirecionais** (o primeiro pacote define o sentido «cliente para servidor»).
4. `pcap_para_eventos` e `escrever_eve` emitem eventos no formato do `eve.json`: um `flow` por fluxo e um `alert` quando o fluxo casa com uma das **duas regras de teste**: `9100001` (qualquer tráfego ICMP) e `9100002` (uma origem que manda SYN para 20 portas ou mais).

Resultado fixo: **29 fluxos** e **27 alertas de regra** (2 ICMP + 25 de varredura).

## 3. `test_transforma_eve.py`: do `eve.json` para o CSV de fluxos (17)

Testa `scripts/transforma_eve.py`, que lê o `eve.json` do Suricata e produz uma linha de features por fluxo. É a base do extrator do projeto.

**Classe `TestParseIsoSeconds`: converte o carimbo de tempo em segundos**

| Teste | O que verifica |
| --- | --- |
| `formato_do_suricata_com_fracao` | `2025-08-20T16:00:00.000000+0000` vira `1755705600.0`. É o formato real do Suricata. |
| `formato_sem_fracao` | Aceita o mesmo carimbo sem microssegundos. |
| `fuso_com_dois_pontos` | Aceita fuso escrito como `+00:00`. |
| `valores_invalidos_retornam_none` | `None`, texto vazio, texto qualquer, número inteiro e decimal devolvem `None` em vez de quebrar. |

**Classe `TestSafeIntEDiv`: conversões seguras**

| Teste | O que verifica |
| --- | --- |
| `safe_int_converte_e_usa_padrao` | `"12"` vira 12, `12.7` vira 12, e `None`, `True`, `"abc"` e lista vazia caem no valor padrão (`True` não vira 1). |
| `safe_div` | `10/2 = 5`; divisor zero ou `None` devolve `0.0`, sem erro de divisão. |

**Classe `TestBuildRow`: monta a linha de features de um evento**

Usa um evento `flow` com 10 pacotes e 1000 bytes para o servidor, 5 pacotes e 500 bytes de volta, duração de 2 s.

| Teste | O que verifica |
| --- | --- |
| `colunas_seguem_a_ordem_do_contrato_do_extrator` | As chaves da linha são exatamente `FIELDNAMES`, na ordem. |
| `mapeia_identificacao_do_fluxo` | IPs, portas, protocolo, serviço (`app_proto`) e estado saem nas colunas certas. |
| `calcula_duracao_cargas_e_tamanhos_medios` | Duração 2,0 s; carga de ida 500 bytes/s; de volta 250; tamanho médio de pacote 100 nos dois sentidos; `stime` e `ltime` com 6 casas. |
| `nao_forja_rotulo` | A coluna `Label` sai vazia: o extrator não inventa a classe do fluxo. |
| `evento_sem_bloco_flow_usa_zeros` | Sem o bloco `flow`, contagens e durações viram 0 e os textos ficam vazios. |
| `fim_antes_do_inicio_nao_gera_duracao_negativa` | Fim anterior ao início resulta em duração 0, não negativa. |
| `duracao_zero_zera_as_cargas` | Duração 0 não causa divisão por zero: as cargas ficam 0. |
| `sem_pacotes_zera_tamanho_medio` | Sem pacotes de resposta, o tamanho médio de volta é 0. |
| `is_sm_ips_ports` | A coluna vale 0 normalmente e 1 quando origem e destino têm o mesmo IP e a mesma porta. |

**Classe `TestTransformEve`: o arquivo inteiro**

| Teste | O que verifica |
| --- | --- |
| `grava_somente_eventos_flow_e_conta_json_invalido` | Entre um `flow`, um `alert`, uma linha em branco, um JSON quebrado e uma lista JSON, só o `flow` vai ao CSV. O JSON quebrado é contado e avisado como «linha 4». A pasta de saída é criada. |
| `arquivo_sem_fluxos_gera_apenas_cabecalho` | Um `eve.json` sem fluxos gera CSV só com o cabeçalho. |

## 4. `test_transformar_suricata.py`: `eve.json` para vários CSVs (8)

Testa `scripts/transformar_suricata.py`, que gera quatro CSVs: fluxos, alertas, eventos de aplicação e resumo. Esse script usa caminhos fixos; os testes trocam as constantes `ARQUIVO_ENTRADA` e `PASTA_SAIDA` por pastas temporárias e as restauram no final.

| Teste | O que verifica |
| --- | --- |
| `calcular_duracao` | Início e fim com 2 s de diferença dão `2.0`. |
| `duracao_nunca_e_negativa` | Fim antes do início dá 0. |
| `duracao_aceita_fuso_sem_dois_pontos_do_suricata` | O formato `+0000` com fração (`2.5` s) é aceito. Isso exige Python 3.11 ou mais novo. |
| `duracao_invalida_retorna_none` | Entradas ausentes ou inválidas dão `None`. |
| `numero` | Converte texto e número em decimal; vazio e inválido dão `None`. |
| `gera_os_quatro_csvs` | Com um fluxo, um alerta, um evento HTTP, um DNS e uma linha quebrada: o CSV de fluxos tem 1 linha com duração 2,0, carga 500 e flags TCP `1b`; o de alertas traz o `signature_id` 2100366; o de aplicação junta consultas DNS com vírgula; o resumo conta 1 de cada tipo; e o aviso «Linhas JSON inválidas: 1» aparece. |
| `fluxo_sem_duracao_deixa_cargas_vazias` | Sem horário de término, duração e cargas saem vazias, não zero. |
| `arquivo_inexistente_avisa_e_nao_gera_csv` | Sem `eve.json`, o script imprime `ERRO` e não cria nenhum CSV. |

## 5. `test_manifesto.py`: registro da execução do Suricata (11)

Testa `services/suricata/manifesto.py` (IDS 14), que grava um `execucao.json` com tudo o que permite repetir a execução: hashes, versões e contagens.

| Classe e teste | O que verifica |
| --- | --- |
| `TestSha256.hash_conhecido` | O SHA-256 de `abc` é o valor conhecido (`ba7816bf...`). |
| `TestSha256.arquivo_maior_que_um_bloco` | Um arquivo de mais de 1 MiB dá o mesmo hash que o `hashlib` (leitura em blocos correta). |
| `TestSha256.arquivo_inexistente_retorna_none` | Arquivo ausente dá `None`. |
| `TestSaidaComando.captura_a_saida_padrao` | Executa de verdade `python -c print('oi')` e captura `oi`. |
| `TestSaidaComando.comando_inexistente_retorna_vazio` | Comando que não existe dá texto vazio, sem erro. |
| `TestBuildInfo.extrai_versao_e_features` | Com a saída do Suricata simulada, extrai `8.0.3 RELEASE` e a lista de features. |
| `TestBuildInfo.sem_suricata_instalado` | Sem Suricata, devolve só uma versão vazia. |
| `TestResumoEve.conta_eventos_e_regras_do_ultimo_stats` | Conta eventos por tipo e soma regras carregadas (150), com falha (1) e ignoradas (2) do último `stats`, mais 11.627 pacotes decodificados. |
| `TestResumoEve.eve_inexistente_retorna_resumo_vazio` | Sem `eve.json`, o resumo é vazio. |
| `TestMain.registra_hashes_versoes_e_contagens` | O `main` grava `execucao.json` com tarefa `IDS 14`, data no formato certo, tamanho e hash do PCAP, hash da configuração, o arquivo de regras travado, a imagem Docker e as contagens do eve. |
| `TestMain.sem_arquivo_de_lock_grava_lock_vazio` | Sem arquivo de lock de regras, o campo vai vazio. |

## 6. `test_cobertura_pareto.py`: cobertura do ranking 80/20 (18)

Testa `services/suricata/cobertura_pareto.py`, que diz, para cada categoria de ataque do ranking de Pareto, se o Suricata gera alerta. Um erro na **classificação** desloca a cobertura inteira sem aviso, por isso há um caso para cada regra.

| Classe e teste | O que verifica |
| --- | --- |
| `TestClassificacao.normalizar_protocolo` | `6`, `6.0` e `tcp` viram `TCP (6)`; `1` e `icmp` viram `ICMP (1)`; `17` vira UDP; `0` vira `HOPOPT/Zero (0)`. |
| `TestClassificacao.classificar_por_protocolo_e_porta` | ICMP; TCP 53; TCP 80, 8180 e 8009 (web); TCP 21 (FTP); outras portas TCP (varredura); UDP; protocolo 0; outros. |
| `TestClassificacao.origem_da_regra` | Assinaturas `ET` e `GPL` são do ET Open; `SURICATA` é do motor; o resto é «outra». |
| `TestClassificacao.ranking_padrao_cobre_todas_as_categorias_prioritarias` | As categorias prioritárias do ranking padrão são ICMP, TCP 53 e varredura. |
| `TestLeitura.ler_ranking_sem_arquivo_devolve_copia_do_padrao` | Sem CSV, devolve uma **cópia** do ranking padrão (alterar a cópia não afeta o original). |
| `TestLeitura.ler_ranking_do_csv_da_ids_6` | Lê o CSV da IDS 6 e entende `SIM` e `NÃO` na coluna de prioridade. |
| `TestLeitura.ler_eve_separa_fluxos_alertas_e_conta_tipos` | Separa fluxos e alertas do `eve.json` e conta os tipos. |
| `TestLeitura.ler_regras_distingue_habilitadas_e_comentadas` | Regras comentadas com `#` ficam desabilitadas; linhas que não são regras são ignoradas. |
| `TestLeitura.ler_regras_sem_arquivo` | Sem arquivo de regras, devolve vazio. |
| `TestCategoriaDoAlerta` (3 testes) | A categoria de um alerta vem do fluxo quando ele existe; senão, da porta do próprio alerta; em alerta `to_client`, usa a porta de **origem**. |
| `TestEstadoReferencias` (2 testes) | As regras de referência de uma categoria aparecem como `habilitada`, `desabilitada` ou `ausente`; categorias sem referência dão lista vazia. |
| `TestCalcular.status_de_cada_categoria` | Num cenário pequeno, ICMP fica `COBERTA`, TCP 53 só pelo motor (`SO_MOTOR`), varredura e UDP `NAO_COBERTA`, web e FTP `SEM_FLUXO`. |
| `TestCalcular.contadores_da_categoria_coberta` | Conta fluxos, fluxos com alerta e alertas por origem. |
| `TestCalcular.assinaturas_ordenadas_por_quantidade` | As assinaturas vêm da mais para a menos frequente. |
| `TestCalcular.uma_linha_por_categoria_do_ranking` | Há exatamente uma linha de resultado por categoria. |

## 7. `test_pcap_sintetico.py`: o PCAP completo do laboratório (7)

Testa `lab/gera_pcap_sintetico.py`. Como PCAPs não são versionados, o gerador precisa produzir **sempre o mesmo arquivo**.

| Teste | O que verifica |
| --- | --- |
| `cabecalho_pcap_classico_ethernet` | Número mágico `0xA1B2C3D4`, versão 2.4 e tipo de enlace Ethernet. |
| `total_de_pacotes_confere_com_o_arquivo_de_cenarios` | Percorrendo todos os registros, o número de pacotes bate com a soma do `.cenarios.json`. |
| `e_pequeno_o_bastante_para_o_ci` | O arquivo tem menos de 5 MiB. |
| `saida_e_deterministica` | Duas gerações produzem arquivos idênticos byte a byte. |
| `todo_cenario_tem_pacotes_e_tempo_crescente` | Todo cenário tem pacotes e os cenários começam em ordem cronológica. |
| `categorias_pertencem_ao_ranking_pareto` | Os nomes das categorias geradas existem no ranking do Pareto. |
| `cobre_as_tres_categorias_prioritarias_80_20` | O PCAP contém as três categorias prioritárias. |

## 8. `test_pcap_para_eve.py`: o Suricata simulado (10)

Garante que o estágio de apoio da seção 2 está correto. Se ele errasse, o teste de integração passaria ou falharia pelo motivo errado.

| Teste | O que verifica |
| --- | --- |
| `pcap_e_pequeno` | 336 pacotes e menos de 64 KiB. |
| `pcap_e_deterministico` | Duas gerações dão arquivos idênticos. |
| `agrupa_em_29_fluxos_com_tuplas_distintas` | 29 fluxos, todos com 5-tuplas e identificadores distintos. |
| `fluxos_por_protocolo` | 2 ICMP, 26 TCP e 1 UDP. |
| `ping_flood_tem_muitos_pacotes_e_nenhuma_resposta` | O maior fluxo é ICMP, com 150 pacotes de ida, 0 de volta e sem portas. |
| `ping_normal_tem_resposta` | O ping para o gateway tem 3 pacotes de ida e 3 de volta. |
| `sessao_web_e_fechada_e_identificada_como_http` | A sessão para a porta 80 termina fechada e marcada como `http`. |
| `alertas_simulados_por_regra` | 2 alertas da regra ICMP e 25 da regra de varredura. |
| `nem_udp_flood_nem_web_geram_alerta_de_regra` | A inundação UDP e a sessão web não geram alerta de regra. |
| `alerta_tem_os_campos_do_formato_eve` | O alerta traz os campos do `eve.json` (carimbo, `flow_id`, IPs, protocolo e o bloco `alert`) e não traz o bloco `flow`. |

## 9. `test_capture_stream.py`: o serviço de captura (34)

Testa `services/capture/capture_stream.py` (IDS 16). O serviço executa o Suricata sobre um PCAP (ou interface de rede), acompanha o `eve.json` que ele grava e **publica cada fluxo no Redis Stream `ids:flows`**, como campos soltos em texto. Complementa o `test_capture_stream.py` que fica dentro da pasta do serviço.

O Redis não é usado de verdade: o teste entrega ao serviço um cliente falso (`RedisFalso`) que apenas anota cada chamada `xadd`.

**Classe `TestNormalizacao`: pequenas funções**

| Teste | O que verifica |
| --- | --- |
| `normalize_proto` | Códigos viram nomes (`1` ICMP, `2` IGMP, `6` TCP, `17` UDP, `58` IPv6-ICMP); espaços e maiúsculas são tratados; vazio, `0`, `0.0` e `None` viram texto vazio. |
| `nome_ipv6_icmp_vira_maiusculas_comportamento_atual` | O nome `IPv6-ICMP` (como o Suricata escreve) vira `IPV6-ICMP`; só o código 58 mantém a grafia original. É um teste de **caracterização**: registra o comportamento de hoje para que uma mudança seja consciente. |
| `parse_iso_seconds` | Os três formatos de carimbo de tempo dão `1755705600.0`; entradas inválidas dão `None`. |
| `safe_int` | Converte números e textos numéricos; `True`, texto e `None` caem no padrão. |

**Classe `TestBuildRow`: monta a linha de um fluxo**

| Teste | O que verifica |
| --- | --- |
| `colunas_na_ordem_de_fieldnames` | As colunas são exatamente `FIELDNAMES`, na ordem. |
| `calculos_derivados` | Horários com 6 casas, duração 2,0, cargas 500 e 250, tamanhos médios 100 e `Label` vazio. |
| `evento_sem_bloco_flow` | Sem o bloco `flow`, tudo vira 0 e os horários ficam vazios. |
| `fim_antes_do_inicio_nao_gera_duracao_negativa` | Duração nunca é negativa. |
| `icmp_sem_portas` | ICMP não tem portas: ficam 0 e 0, com protocolo `ICMP`. |
| `mesmo_ip_e_porta_marca_is_sm_ips_ports` | A coluna vale 1 quando origem e destino coincidem. |

**Classe `TestCoerenciaComOutrosArquivos`: o serviço concorda com o resto do projeto**

| Teste | O que verifica |
| --- | --- |
| `colunas_publicadas_pertencem_ao_contrato_de_features` | Toda coluna publicada existe em `docs/contracts/features_contract_v0.yaml` (sem diferenciar maiúsculas). |
| `mesmas_colunas_do_extrator_do_laboratorio` | `FIELDNAMES` é igual ao de `scripts/transforma_eve.py`. |
| `build_row_e_igual_ao_do_script_exceto_a_normalizacao_de_proto` | O `build_row` do serviço é uma cópia da lógica do script. Para 4 eventos diferentes, as duas versões dão a mesma linha. Avisa se as cópias começarem a divergir. |

**Classe `TestPublishRow`: gravar no Redis**

| Teste | O que verifica |
| --- | --- |
| `publica_campos_soltos_em_texto_e_so_as_colunas_do_contrato` | A mensagem vai ao stream pedido, com os campos soltos (não um `payload` JSON), todos em texto, só com as colunas do contrato (uma coluna extra é descartada). |
| `campo_nulo_vira_texto_vazio` | `None` não vai ao Redis; vira texto vazio. |
| `maxlen_aproximado_so_quando_positivo` | Com limite 500, o `xadd` leva `maxlen=500` e `approximate=True`; com `None` ou 0, vai sem limite. |
| `nao_publica_flow_id` | Documenta que hoje **não** se publica o `flow_id` do Suricata. O serviço de alertas liga regra e ML pela 5-tupla por causa disso. |

**Classe `TestBuildSuricataCmd`: o comando do Suricata**

| Teste | O que verifica |
| --- | --- |
| `modo_pcap` | Gera `suricata -r <pcap> -l <pasta de logs>`. |
| `modo_pcap_com_arquivo_inexistente` | PCAP ausente levanta `FileNotFoundError`. |
| `modo_ao_vivo_usa_a_interface` | No modo ao vivo, usa `-i <interface>`. |
| `modo_invalido` | Modo desconhecido levanta `ValueError`. |

**Classe `TestTailAndPublish`: acompanhar o `eve.json` e publicar**

Este é o coração do serviço. Para simular o Suricata, o teste usa um `ProcessoFalso`: a cada vez que o serviço pergunta se o processo terminou (`poll`), o teste executa uma ação (por exemplo, acrescentar linhas ao arquivo) e responde «ainda rodando» (`None`) ou «terminou» (`0`). Se o serviço nunca parar, o teste falha após 50 consultas em vez de travar.

| Teste | O que verifica |
| --- | --- |
| `publica_so_eventos_flow_e_ignora_ruido` | Entre dois fluxos há um alerta, uma linha em branco, um JSON quebrado e uma lista: só os dois fluxos são publicados, e o JSON quebrado gera aviso com o número da linha. |
| `le_incrementalmente_sem_republicar` | Linhas acrescentadas **durante** a execução são lidas, e as já lidas não são publicadas de novo. |
| `aguarda_o_eve_json_aparecer` | Se o arquivo ainda não existe, o serviço espera em vez de falhar. |
| `arquivo_truncado_volta_ao_inicio` | Se o arquivo for recriado menor (rotação de log), volta ao início e lê o novo conteúdo. |
| `respeita_o_stream_e_o_maxlen` | Usa o nome de stream e o limite que lhe foram dados. |
| `snapshot_csv_quando_solicitado` | Quando pedido, grava também um CSV com o cabeçalho e uma linha por fluxo. |
| `sem_csv_nenhum_arquivo_e_criado` | Sem esse pedido, nenhum CSV é criado. |

**Classe `TestConnectRedis`: reconexão**

| Teste | O que verifica |
| --- | --- |
| `tenta_de_novo_ate_conseguir` | Falha duas vezes, conecta na terceira, espera entre as tentativas e confere a conexão com `ping`. A espera é simulada para o teste ser rápido. |
| `desiste_depois_das_tentativas` | Esgotadas as tentativas, levanta `RuntimeError` com a causa. |

**Classe `TestMain`: configuração por variáveis de ambiente**

| Teste | O que verifica |
| --- | --- |
| `padroes_seguem_o_contrato_de_streams` | Sem configuração, publica em `ids:flows` com limite de 10.000 mensagens e roda `suricata -r <pcap> -l <pasta>`. |
| `remove_o_eve_json_antigo_no_modo_pcap` | No modo PCAP, o `eve.json` antigo é apagado antes de começar, para não misturar execuções. |
| `variaveis_de_ambiente_sobrescrevem_os_padroes` | `REDIS_STREAM`, `REDIS_MAXLEN` (vazio = sem limite) e `CSV_OUTPUT` são respeitados. |
| `suricata_com_erro_no_modo_pcap_levanta_excecao` | Se o Suricata terminar com código diferente de 0, o serviço falha com `RuntimeError`. |

## 10. `test_inference_service.py`: o serviço de inferência (30)

Testa `services/inference` (IDS 17). O serviço lê os fluxos de `ids:flows`, valida cada um (`FlowRecord`), passa as 13 features ao modelo de ML, e publica o resultado em `ids:ml_predictions`. Fluxos inválidos vão para `ids:invalid_flows`. **Precisa do pydantic.**

Para não depender de Redis nem de MLflow, o teste usa um `RedisDeStreams` falso (guarda o que foi publicado e confirmado) e dois modelos falsos: um com `predict_proba` e outro só com `predict`.

**Classe `TestParseStreamFields`: formatos aceitos na mensagem**

| Teste | O que verifica |
| --- | --- |
| `campos_soltos_voltam_como_estao` | Campos soltos são devolvidos (em uma cópia). |
| `campo_payload_com_json` | Um campo `payload` com JSON é aberto. |
| `payload_que_nao_e_objeto_e_erro` | `payload` que é lista JSON é recusado. |
| `payload_com_json_quebrado_e_erro` | JSON inválido é recusado. |

**Classe `TestFlowRecord`: validação do fluxo**

Usa linhas geradas pelo **código real do capture**, convertidas em texto como o Redis faz.

| Teste | O que verifica |
| --- | --- |
| `aceita_o_fluxo_como_o_capture_publica` | Uma linha do capture é aceita e convertida nos tipos certos (portas inteiras, duração decimal, `stime` como número). |
| `state_e_service_vazios_viram_unknown` | Estado e serviço vazios viram `unknown`. |
| `proto_vazio_vira_unknown` | O mesmo para o protocolo. |
| `coluna_label_do_capture_e_ignorada` | A coluna `Label` que o capture envia não entra nas features. |
| `rejeita_valores_fora_do_contrato` | Recusa porta acima de 65535, porta negativa, bytes negativos, duração negativa, IP vazio, `is_sm_ips_ports` diferente de 0 e 1, e contagem que não é número. |
| `rejeita_campo_obrigatorio_ausente` | Fluxo sem `dst_ip` é recusado. |
| `fluxo_sem_timestamps_e_rejeitado` | Quando o `eve.json` não traz início e fim, o capture envia `stime` e `ltime` vazios e a inferência recusa o fluxo. Documenta esse comportamento. |
| `features_do_modelo_sao_so_as_13_colunas` | O modelo recebe apenas `proto`, `state`, `service`, `dur`, `sbytes`, `dbytes`, `spkts`, `dpkts`, `sload`, `dload`, `smeansz`, `dmeansz` e `is_sm_ips_ports`, nessa ordem. Sem IPs, portas nem horários. |

**Classe `TestScoreEVersaoDoModelo`: ler o resultado do modelo**

| Teste | O que verifica |
| --- | --- |
| `predict_proba_usa_a_probabilidade_da_classe_ataque` | Probabilidade 0,8 dá classe 1; 0,3 dá classe 0; **0,5 dá classe 1** (o limite é « maior ou igual »). |
| `modelo_so_com_predict_inteiro` | Sem `predict_proba`, a classe 1 vira score 1,0 e a classe 0 vira 0,0. |
| `modelo_so_com_predict_que_devolve_classe_e_score` | Um `predict` que devolve `[1, 0.9]` é entendido como classe e score. |
| `predict_proba_dentro_do_wrapper_do_mlflow` | Encontra o `predict_proba` dentro do modelo embrulhado pelo MLflow. |
| `resolve_model_version_prefere_model_version_depois_version_e_run_id` | A versão do modelo vem de `model_version`, senão `version`, senão `run_id`, senão do valor padrão. |

**Classe `TestProcessMessage`: processar uma mensagem**

| Teste | O que verifica |
| --- | --- |
| `fluxo_valido_publica_a_classificacao_e_confirma` | Publica em `ids:ml_predictions` **um único campo `payload`** com 10 chaves (`flow_id`, IPs, portas, protocolo, `prediction`, `score`, `model_name`, `model_version`), e confirma (`xack`) a mensagem no stream e grupo de origem. |
| `modelo_recebe_so_as_features` | O modelo recebe uma linha com 13 colunas e sem `src_ip`. |
| `aceita_o_fluxo_dentro_de_payload_json` | O mesmo fluxo, enviado dentro de `payload`, é aceito. |
| `fluxo_invalido_vai_para_o_stream_de_invalidos_e_e_confirmado` | Fluxo inválido não gera predição; vai para `ids:invalid_flows` com o `message_id`, o erro e os campos originais; e é confirmado, para não ser reprocessado para sempre. |
| `payload_com_json_quebrado_tambem_e_rejeitado` | O mesmo para JSON quebrado. |
| `nomes_de_streams_podem_ser_trocados` | Os nomes dos streams de entrada, saída e inválidos são configuráveis. |

**Classe `TestRunOnceEPendentes`: lote, pendentes e grupo de consumo**

| Teste | O que verifica |
| --- | --- |
| `contagem_de_classificados_e_rejeitados` | De 3 mensagens (2 válidas e 1 com IP vazio): 2 classificadas, 1 rejeitada, 3 confirmadas. |
| `stream_vazio_nao_faz_nada` | Stream vazio dá contagem zero e nada publicado. |
| `recupera_mensagens_pendentes_de_outro_consumidor` | Mensagens que outro consumidor leu e não confirmou são reassumidas e processadas. |
| `cliente_sem_xautoclaim_nao_quebra` | Um Redis antigo sem essa função não derruba o serviço. |
| `ensure_group_cria_o_grupo_do_inicio_do_stream` | O grupo de consumo é criado a partir do início do stream (`0`), criando o stream se preciso. |
| `ensure_group_ignora_grupo_ja_existente` | O erro «grupo já existe» (`BUSYGROUP`) é ignorado. |
| `ensure_group_propaga_outros_erros` | Qualquer outro erro (por exemplo, conexão recusada) sobe normalmente. |


## 11. `test_contratos_entre_servicos.py`: contratos entre serviços (10)

Valida que a saída real de cada serviço do pipeline é aceita como entrada pelo próximo, usando as funções e modelos reais (`capture_stream`, `schema` da inferência, `publisher` do Suricata, `models` e `decision` do `alerts`). **Precisa do pydantic.**

**Classe `TestCaptureParaInference`: `capture` → `inference`**

| Teste | O que verifica |
| --- | --- |
| `toda_linha_do_capture_e_aceita_pela_validacao` | Para `TCP`, `UDP` e `ICMP`, o dicionário gerado por `capture_stream.build_row` e convertido em texto é aceito por `FlowRecord.model_validate` mantendo o protocolo. |
| `colunas_do_capture_cobrem_as_obrigatorias_do_schema` | Todos os campos obrigatórios de `FlowRecord` estão presentes em `capture_stream.FIELDNAMES`. |

**Classe `TestInferenceParaAlerts`: `inference` → `alerts`**

| Teste | O que verifica |
| --- | --- |
| `predicao_e_aceita_pelo_modelo_do_alerts` | O JSON emitido por `ClassificationResult` é aceito por `MLPrediction.model_validate` com `score`, `model_name`, `model_version` e `flow_id` igual a `None` (já que o capture não publica `flow_id`). |
| `predicao_acima_do_limiar_vira_alerta_de_ml` | Com `score = 0.93` e `threshold = 0.5`, `decision.from_prediction` gera rascunho com `source = "ml"`, `score = 0.93` e `model_version = "3"`. |
| `score_igual_ao_limiar_ja_vira_alerta` | Com `score = 0.5` igual ao `threshold = 0.5`, já gera alerta. |
| `predicao_abaixo_do_limiar_nao_vira_alerta` | Com `score = 0.2` abaixo do `threshold = 0.5`, devolve `None`. |

**Classe `TestSuricataParaAlerts`: publicador do Suricata → `alerts`**

| Teste | O que verifica |
| --- | --- |
| `payload_do_publicador_e_aceito_e_origem_final_e_suricata` | O payload de `publisher.transform_alert` traz `source = "regra"` no stream, é aceito por `SuricataAlert.model_validate`, e `decision.from_rule` converte para `source = "suricata"` (valor aceito pelo banco), preservando `signature`, `severity` e `flow_id`. |
| `alerta_de_regra_nao_depende_do_limiar` | Alertas de regra sempre viram rascunho de alerta em `decision.from_rule`, sem depender de limiar. |

**Classe `TestLigacaoEntreRegraEMl`: vínculo pela 5-tupla**

| Teste | O que verifica |
| --- | --- |
| `a_5_tupla_e_igual_nos_dois_caminhos` | Para TCP, UDP e ICMP, a 5-tupla (`src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`) produzida pelo caminho de ML é idêntica à produzida pelo caminho de regra. |
| `icmp_usa_porta_zero_nos_dois_lados` | Em fluxos e alertas ICMP, ambos os caminhos normalizam `src_port` e `dst_port` para `(0, 0)`. |

## 12. `test_esquema_postgres.py`: migrações 001 e 002 (35)

Testa os arquivos SQL em `services/postgres/migrations/` em duas camadas: análise estática (sem banco) e execução real em PostgreSQL 15+ (em esquema temporário isolado, que é apagado ao final).

**Classe `TestMigracao001Estatica`: análise estática da migração 001 (10 testes)**

| Teste | O que verifica |
| --- | --- |
| `cria_as_quatro_tabelas_esperadas` | Cria exatamente `flows`, `alerts`, `model_versions` e `schema_migrations`. |
| `e_idempotente` | Usa `IF NOT EXISTS` em tabelas e índices e `ON CONFLICT (version) DO NOTHING`. |
| `roda_dentro_de_uma_transacao` | Começa com `BEGIN` e termina com `COMMIT`. |
| `registra_a_propria_versao` | Registra `'001_initial_schema'` em `schema_migrations`. |
| `origem_do_alerta_e_restrita` | A restrição `CHECK` de `alerts.source` aceita apenas `'suricata'` e `'ml'`. |
| `alerta_aponta_para_fluxo_e_nao_bloqueia_remocao` | `alerts.flow_id` referencia `flows(id)` com `ON DELETE SET NULL`. |
| `portas_limitadas_a_16_bits` | `src_port` e `dst_port` possuem `BETWEEN 0 AND 65535`. |
| `fim_do_fluxo_nao_pode_ser_anterior_ao_inicio` | Existe a restrição `ended_at >= started_at`. |
| `versao_do_modelo_e_unica_por_nome` | `model_versions` possui `UNIQUE (model_name, version)`. |
| `indices_esperados` | Cria `idx_flows_started_at`, `idx_alerts_flow_id`, `idx_alerts_occurred_at` e `idx_alerts_source`. |

**Classe `TestMigracao002Estatica`: análise estática da migração 002 (8 testes)**

| Teste | O que verifica |
| --- | --- |
| `nao_cria_tabelas` | Não contém `CREATE TABLE`. |
| `roda_dentro_de_uma_transacao_e_registra_a_versao` | Usa `BEGIN`/`COMMIT`, registra `'002_alerts_score_model_version'` e usa `ON CONFLICT (version) DO NOTHING`. |
| `e_idempotente` | Usa `ADD COLUMN IF NOT EXISTS`, `CREATE [UNIQUE] INDEX IF NOT EXISTS` e checa `pg_constraint` antes de adicionar restrição. |
| `acrescenta_colunas_em_alerts` | Adiciona `score DOUBLE PRECISION`, `model_version_id BIGINT REFERENCES model_versions(id) ON DELETE SET NULL` e `stream_message_id TEXT`. |
| `acrescenta_o_identificador_externo_em_flows` | Adiciona `external_flow_id TEXT` em `flows`. |
| `alerta_de_ml_exige_modelo_e_score` | Cria a restrição `alerts_ml_requires_model` exigindo `model_version_id` e `score` não nulos quando `source = 'ml'`. |
| `indices_unicos_e_de_apoio` | Cria `ux_alerts_source_stream_message`, `ux_flows_external_flow_id`, `ux_flows_tuple` e `idx_alerts_model_version_id`. |
| `indice_da_5_tupla_trata_nulos_como_iguais` | `ux_flows_tuple` usa `NULLS NOT DISTINCT` (recurso do PostgreSQL 15+). |

**Classe `TestMigracoesCoerentesComOServicoAlerts`: SQL × `repository.py` (3 testes)**

| Teste | O que verifica |
| --- | --- |
| `colunas_gravadas_em_alerts_existem` | Todas as 10 colunas do `INSERT INTO alerts` em `services/alerts/alerts_service/repository.py` existem nas migrações 001/002. |
| `colunas_gravadas_em_flows_existem` | Todas as colunas de `_FLOW_COLS` mais `external_flow_id` existem nas migrações. |
| `alvos_de_on_conflict_batem_com_os_indices_unicos` | As 4 cláusulas `ON CONFLICT` de `repository.py` correspondem exatamente aos índices únicos e `UNIQUE` definidos nas migrações. |

**Classe `TestMigracoesNoPostgres`: execução em banco real (14 testes)**

Precisa de `TEST_DATABASE_URL` e `psycopg`.

| Teste | O que verifica |
| --- | --- |
| `tabelas_criadas` | As 4 tabelas existem no esquema após aplicar as migrações 001 e 002. |
| `aplicar_duas_vezes_nao_duplica_as_versoes` | Reexecutar as migrações mantém apenas `001_initial_schema` e `002_alerts_score_model_version` em `schema_migrations`. |
| `aceita_alerta_de_regra_sem_modelo_e_de_ml_com_modelo_e_score` | Insere um alerta `suricata` sem modelo e um alerta `ml` com `score` e `model_version_id`. |
| `rejeita_alerta_de_ml_sem_modelo_ou_sem_score` | Levanta `CheckViolation` para `source = 'ml'` sem `model_version_id` ou sem `score`. |
| `rejeita_origem_fora_da_lista` | Levanta `CheckViolation` ao tentar inserir `source = 'regra'`. |
| `mensagem_do_stream_nao_duplica_o_alerta` | Levanta `UniqueViolation` para o mesmo par `(source, stream_message_id)`. |
| `alertas_sem_identificador_de_mensagem_nao_colidem` | Vários alertas com `stream_message_id` nulo são aceitos normalmente. |
| `flow_id_do_suricata_e_unico` | Levanta `UniqueViolation` ao repetir `external_flow_id` em `flows`. |
| `fluxos_sem_flow_id_podem_se_repetir_com_ips_diferentes` | Fluxos sem `external_flow_id` com 5-tuplas diferentes são aceitos. |
| `mesma_5_tupla_sem_flow_id_e_sem_inicio_e_rejeitada` | Mesmo com `started_at` nulo, a mesma 5-tupla repetida levanta `UniqueViolation` por causa de `NULLS NOT DISTINCT`. |
| `rejeita_porta_invalida` | Porta fora de 0–65535 (ex.: 70000) levanta `CheckViolation`. |
| `rejeita_fim_anterior_ao_inicio` | `ended_at < started_at` levanta `CheckViolation`. |
| `remover_fluxo_mantem_o_alerta_sem_vinculo` | Ao apagar um fluxo, o alerta permanece com `flow_id = NULL`. |
| `versao_de_modelo_duplicada_e_rejeitada` | Repetir `(model_name, version)` em `model_versions` levanta `UniqueViolation`. |

## 13. `test_integracao_pipeline_real.py`: do PCAP ao banco (18)

Executa o pipeline real completo ponta a ponta: gera o PCAP pequeno (`_pcap_para_eve.py`), produz o `eve.json` (simulado ou real via `IDS_EVE`), executa o `capture_stream`, o publicador do Suricata, o `InferenceWorker` (com `ModeloDeTeste` sobre `fakeredis`) e o consumidor `alerts_service` gravando em um esquema isolado no PostgreSQL.

Precisa de `TEST_DATABASE_URL`, Python 3.11+ e `pydantic`, `redis`, `fakeredis`, `psycopg`.

### Passo a passo da preparação (`setUpClass`)

1. **PCAP e `eve.json`**: gera `pequeno.pcap` e `eve.json` simulado (ou lê o arquivo indicado em `IDS_EVE`).
2. **Captura (`capture_stream.tail_and_publish`)**: publica os eventos `flow` em `ids:flows` no `fakeredis`.
3. **Publicador do Suricata (`publisher.process_eve_file`)**: publica os eventos `alert` em `ids:suricata_alerts`.
4. **Inferência (`predictor.InferenceWorker`)**: consome `ids:flows` em lotes, pontua com `ModeloDeTeste` (`spkts >= 100` e `dpkts == 0` → `0.95`, caso contrário `0.05`) e publica em `ids:ml_predictions`.
5. **Banco e Alertas (`alerts_service.consumer`)**: cria um esquema temporário no PostgreSQL, aplica as migrações 001 e 002, cria os grupos de consumo e processa os dois streams até esvaziar.

### **Classe `TestPipelineDoPcapAoBanco`: verificação do pipeline (15 testes)**

| Etapa / Grupo | Teste | O que verifica |
| --- | --- | --- |
| Entrada | `entrada_e_um_pcap_pequeno` | O PCAP gerado tem menos de 64 KiB. |
| Capture | `capture_publica_um_fluxo_por_evento_flow` | A quantidade publicada pelo capture e presente em `ids:flows` bate com os eventos `flow` do `eve.json`. |
| Publicador | `publicador_envia_todos_os_alertas_do_eve` | Todos os eventos `alert` do `eve.json` chegam em `ids:suricata_alerts`. |
| Inferência | `inference_classifica_todos_os_fluxos` | Soma de classificados e rejeitados bate com o total de fluxos; `ids:ml_predictions` recebe todos os classificados. |
| Inferência | `nenhum_fluxo_do_cenario_simulado_e_rejeitado` | No modo simulado, 0 fluxos são rejeitados e `ids:invalid_flows` fica vazio. |
| Aceitação | `termina_com_alertas_de_regra_e_de_ml_no_banco` | O banco termina com pelo menos 1 alerta `suricata` e 1 alerta `ml`. |
| Aceitação | `alerts_consumiu_os_dois_streams` | Total de mensagens processadas pelo `alerts` soma os alertas do `eve.json` e as predições de ML. |
| Conteúdo | `alertas_de_ml_registram_modelo_score_e_limiar` | Alertas `ml` trazem `score >= 0.5`, `metadata.threshold == 0.5` e vínculo com `('ids-rf', '1')`. |
| Conteúdo | `alertas_de_regra_trazem_assinatura_e_nao_tem_modelo` | Alertas `suricata` têm `signature` preenchida e `score` e `model_version_id` nulos. |
| Vínculo | `todo_alerta_esta_ligado_a_um_fluxo` | Nenhum alerta fica com `flow_id IS NULL`. |
| Confiabilidade | `nenhuma_mensagem_foi_para_o_dead_letter_nem_ficou_pendente` | `alerts.dead` tem 0 mensagens e não há pendentes (`xpending == 0`) nos dois streams. |
| Idempotência | `reprocessar_nao_duplica_alertas` | Rodar `process_pending` e `process_batch` novamente não altera a contagem de alertas no banco. |
| Simulado | `cenario_simulado_gera_27_alertas_de_regra_e_2_de_ml` | No cenário simulado, grava exatamente 27 alertas `suricata`, 2 alertas `ml` e 29 predições em `ids:ml_predictions`. |
| Simulado | `regra_e_ml_do_mesmo_fluxo_compartilham_a_linha_de_flows` | O ping flood (`ICMP`, porta 0) gera alerta nas duas origens apontando para o mesmo `flow_id`; `flows` tem 28 linhas (27 de regra + inundação UDP). |
| Simulado | `ml_pega_a_inundacao_udp_que_nenhuma_regra_viu` | Os alertas `ml` correspondem exatamente aos fluxos `('ICMP', 0)` e `('UDP', 1900)`. |

### **Classe `TestNomesDosStreams`: alinhamento entre serviços (3 testes)**

| Teste | O que verifica |
| --- | --- |
| `fluxos` | `predictor.FLOWS_STREAM` é `"ids:flows"`. |
| `predicoes_de_ml` | `predictor.PREDICTIONS_STREAM` é igual a `config.Settings().ml_stream`. |
| `alertas_de_regra` | `publicador.ALERTS_STREAM` é igual a `config.Settings().rule_stream`. |
