# IDS 13 — Relatório de Equivalência entre Dataset e Captura em Tempo Real

## 1. Objetivo

Verificar a equivalência entre as colunas do dataset utilizado no projeto e os dados produzidos pela cadeia de captura composta por tcpdump, Suricata e scripts Python.

O objetivo é identificar quais atributos podem ser obtidos em tempo real, quais precisam ser calculados e quais ainda necessitam de implementação ou compatibilização.

A análise também busca verificar a consistência matemática das características extraídas e identificar diferenças entre as duas fontes de dados.

## 2. Ambiente utilizado

- Sistema operacional: Ubuntu 24.04.
- Ambiente virtualizado: VirtualBox.
- Ferramenta de captura: tcpdump 4.99.6.
- Sistema de detecção: Suricata 8.0.3.
- Analisador de tráfego: TShark 4.6.4.
- Linguagem de programação: Python 3.
- Interface monitorada: `enp0s3`.
- Arquivo de entrada do processamento: `/var/log/suricata/eve.json`.

## 3. Dataset analisado

Foi utilizado o arquivo `Dataset_completo.csv`, disponibilizado no Kaggle.

Características gerais:

- 368.017 registros.
- 29 colunas.
- 32.279 registros com duração positiva.
- 335.738 registros com duração igual a zero.
- Nenhum registro com duração negativa.
- Não foram identificados valores nulos nas características numéricas analisadas.

As colunas representam informações de endereços IP, portas, protocolos, estados das conexões, duração, bytes, pacotes, características TCP e classificação dos registros.

### 3.1. Estatísticas das características numéricas

Foram analisadas nove características numéricas do dataset.

| Característica | Média | Mínimo | Máximo |
|---|---:|---:|---:|
| dur | 1,19 | 0 | 25.815,18 |
| sbytes | 122,22 | 0 | 7.603.321 |
| dbytes | 2.346,51 | 0 | 211.896.900 |
| Sload | 4.427,51 | 0 | 20.884.615,38 |
| Dload | 1.398,49 | 0 | 10.571.428,57 |
| Spkts | 2,16 | 0 | 67.860 |
| Dpkts | 1,91 | 0 | 141.846 |
| smeansz | 25,51 | 0 | 1.460 |
| dmeansz | 12,45 | 0 | 1.493,86 |

Observou-se uma concentração de valores iguais a zero em diversas características, principalmente na duração, nos bytes recebidos e na quantidade de pacotes recebidos.

### 3.2. Distribuição dos protocolos

O dataset apresenta diferentes representações para os protocolos, incluindo valores numéricos e textuais.

Após a normalização dos valores conhecidos, foram identificadas as seguintes quantidades:

| Protocolo | Registros |
|---|---:|
| TCP | 220.426 |
| UDP | 6.239 |
| ICMP | 132.386 |
| IPv6-ICMP | 472 |
| IGMP | 66 |
| HOPOPT | 8.424 |
| Valor combinado 1,17 | 4 |

Os valores numéricos foram interpretados conforme os números de protocolo IP conhecidos: 6 para TCP, 17 para UDP, 1 para ICMP, 2 para IGMP e 0 para HOPOPT.

A representação `1,17` foi mantida separadamente por não corresponder a um único protocolo.

Na captura do Suricata, foram encontrados:

| Protocolo | Registros |
|---|---:|
| UDP | 1.419 |
| TCP | 764 |
| IPv6-ICMP | 35 |
| ICMP | 2 |

A distribuição demonstra que os dois conjuntos apresentam protocolos em comum. Entretanto, as quantidades não são diretamente comparáveis, pois representam tráfegos diferentes.

### 3.3. Distribuição dos estados e serviços

No dataset, os estados encontrados foram:

| Estado | Registros |
|---|---:|
| 0 | 335.345 |
| new | 18.200 |
| closed | 14.125 |
| established | 347 |

Na captura do Suricata:

| Estado | Registros |
|---|---:|
| established | 1.374 |
| closed | 744 |
| new | 102 |

Os valores demonstram que existem estados com nomes semelhantes nas duas fontes, mas a interpretação e a quantidade precisam ser compatibilizadas antes de uma utilização direta pelo modelo.

Na coluna `service` do dataset, os principais valores encontrados foram:

| Serviço | Registros |
|---|---:|
| 0 | 350.283 |
| http | 15.651 |
| failed | 1.567 |
| dhcp | 154 |
| ftp | 154 |
| tls | 67 |
| ntp | 49 |
| dns | 26 |
| ssh | 23 |
| smb | 19 |
| rfb | 11 |
| smtp | 8 |
| telnet | 5 |

No processamento do Suricata, foram identificados eventos DNS, TLS e HTTP. Entretanto, o campo `app_protocol` do CSV de eventos de aplicação não foi preenchido. Por isso, a identificação dos eventos foi realizada pela coluna `event_type`, que contém os tipos DNS, TLS e HTTP.

## 4. Implementação da coleta

Foi desenvolvido o script `transformar_suricata.py`, responsável por processar os eventos registrados pelo Suricata no arquivo `eve.json`.

O script gera quatro arquivos CSV:

- `fluxos_suricata.csv`: informações dos fluxos de rede.
- `alertas_suricata.csv`: informações dos alertas.
- `eventos_aplicacao_suricata.csv`: informações dos eventos DNS, HTTP e TLS.
- `resumo_eventos.csv`: quantidade de eventos por tipo.

Na execução analisada, foram obtidos:

| Resultado | Quantidade |
|---|---:|
| Fluxos | 2.220 |
| Alertas | 124 |
| Eventos de aplicação | 2.446 |
| Tipos de eventos | 9 |
| Linhas JSON inválidas | 2 |

O CSV de fluxos contém 25 colunas, incluindo campos originais do Suricata e características calculadas pelo script.

## 5. Testes realizados

### 5.1. Comparação entre tcpdump e Suricata

Foram realizadas capturas de tráfego com tcpdump e comparações com os registros de fluxo do Suricata.

- Foi confirmada correspondência de pacotes e bytes em uma conexão TCP analisada.
- Foram analisadas 13 conversas UDP, com correspondência quantitativa após o alinhamento das direções do tráfego.
- A captura controlada registrou 220 pacotes, sem perdas informadas pelo tcpdump.

Os resultados demonstram correspondência nas amostras verificadas, não equivalência de todas as conexões.

### 5.2. Comparação das características numéricas

Foram comparadas as características numéricas disponíveis no dataset e no CSV de fluxos do Suricata.

| Característica | Dataset Kaggle | Suricata |
|---|---:|---:|
| Registros analisados | 368.017 | 2.220 |
| Duração positiva | 32.279 | 2.162 |
| Duração igual a zero | 335.738 | 58 |
| Bytes enviados | `sbytes` | `bytes_toserver` |
| Bytes recebidos | `dbytes` | `bytes_toclient` |
| Pacotes enviados | `Spkts` | `pkts_toserver` |
| Pacotes recebidos | `Dpkts` | `pkts_toclient` |

As colunas de bytes e pacotes apresentam correspondência candidata. Entretanto, os campos `toserver` e `toclient` do Suricata representam direções relativas ao cliente e ao servidor. Portanto, é necessário compatibilizar a orientação dos fluxos antes de considerar esses campos equivalentes a origem e destino do dataset.

A comparação dos valores mínimos e máximos demonstra diferenças nas distribuições das características entre o dataset e a captura do Suricata:

| Característica | Mínimo Kaggle | Mínimo Suricata | Máximo Kaggle | Máximo Suricata |
|---|---:|---:|---:|---:|
| Duração | 0 | 0 | 25.815,18 | 1.200,57 |
| Bytes enviados | 0 | 62 | 7.603.321 | 3.143.236 |
| Bytes recebidos | 0 | 0 | 211.896.900 | 179.031.800 |
| Sload | 0 | 0,61 | 20.884.615,38 | 275.659,82 |
| Dload | 0 | 0 | 10.571.428,57 | 3.779.824,66 |
| Pacotes enviados | 0 | 1 | 67.860 | 14.605 |
| Pacotes recebidos | 0 | 0 | 141.846 | 126.854 |
| smeansz | 0 | 54,52 | 1.460 | 995,96 |
| dmeansz | 0 | 60 | 1.493,86 | 1.440,88 |

As médias também apresentam diferenças:

| Característica | Média no dataset | Média no Suricata |
|---|---:|---:|
| Duração | 1,19 | 15,40 |
| Bytes enviados | 122,22 | 3.477,82 |
| Bytes recebidos | 2.346,51 | 128.587,00 |
| Pacotes enviados | 2,16 | 21,39 |
| Pacotes recebidos | 1,91 | 98,41 |

As diferenças observadas nas médias, nos valores mínimos e máximos estão relacionadas às características dos tráfegos analisados e às condições distintas de captura. Portanto, esses resultados permitem comparar as características e identificar possíveis correspondências, mas não comprovam equivalência estatística entre os dois conjuntos de dados.


### 5.3. Validação das fórmulas

Foram verificadas as seguintes fórmulas:

- `Sload = sbytes / dur`
- `Dload = dbytes / dur`
- `smeansz = sbytes / Spkts`
- `dmeansz = dbytes / Dpkts`

No dataset Kaggle:

| Característica | Casos calculáveis | Correspondências | Divergências |
|---|---:|---:|---:|
| Sload | 32.279 | 32.279 | 0 |
| Dload | 32.279 | 32.279 | 0 |
| smeansz | 345.060 | 345.060 | 0 |
| dmeansz | 14.644 | 14.644 | 0 |

No CSV do Suricata:

| Característica | Casos calculáveis | Correspondências | Divergências |
|---|---:|---:|---:|
| sload_bytes_s | 2.162 | 2.162 | 0 |
| dload_bytes_s | 2.162 | 2.162 | 0 |
| smeansz_bytes_pkt | 2.220 | 2.220 | 0 |
| dmeansz_bytes_pkt | 2.134 | 2.134 | 0 |

As verificações foram realizadas comparando os valores calculados com os valores presentes nos arquivos, utilizando tolerância numérica.

Os resultados demonstram consistência aritmética das características derivadas nas duas fontes.

Entretanto, a consistência das fórmulas não comprova, isoladamente, que os valores de tráfego ou as definições semânticas sejam idênticos.

### 5.4. Valores ausentes e iguais a zero

Também foram analisados os valores iguais a zero e os campos sem preenchimento.

No dataset, destacam-se:

| Característica | Valores iguais a zero |
|---|---:|
| dur | 335.738 |
| sbytes | 324.840 |
| dbytes | 353.373 |
| Sload | 335.345 |
| Dload | 353.533 |
| Spkts | 22.957 |
| Dpkts | 353.373 |
| smeansz | 324.840 |
| dmeansz | 353.373 |

No Suricata:

| Característica | Valores iguais a zero | Valores ausentes |
|---|---:|---:|
| dur_calculada_s | 58 | 0 |
| bytes_toserver | 0 | 0 |
| bytes_toclient | 86 | 0 |
| sload_bytes_s | 0 | 58 |
| dload_bytes_s | 28 | 58 |
| pkts_toserver | 0 | 0 |
| pkts_toclient | 86 | 0 |
| smeansz_bytes_pkt | 0 | 0 |
| dmeansz_bytes_pkt | 0 | 86 |

Os valores ausentes nas taxas de transferência estão relacionados aos fluxos sem duração positiva. Já a média de bytes recebidos por pacote não pode ser calculada quando não há pacotes recebidos.

Essas situações precisam ser tratadas de forma consistente antes da utilização dos dados pelo modelo.

### 5.5. Eventos DNS, HTTP e TLS

A extração dos eventos de aplicação foi verificada.

Distribuição encontrada:

| Tipo de evento | Quantidade |
|---|---:|
| DNS | 1.886 |
| TLS | 416 |
| HTTP | 144 |
| **Total** | **2.446** |

Foram conferidos campos como nomes consultados no DNS, tipos de consulta, métodos HTTP, códigos de resposta, SNI e versões TLS.

A coluna `app_protocol` do CSV de eventos de aplicação permaneceu sem preenchimento nos 2.446 registros analisados. Assim, a classificação dos eventos foi realizada utilizando `event_type`.

## 6. Matriz de equivalência das 29 colunas

| Coluna do Kaggle | Campo correspondente ou situação |
|---|---|
| `srcip` | `src_ip` |
| `sport` | `src_port` |
| `dstip` | `dest_ip` |
| `dsport` | `dest_port` |
| `proto` | `proto` — requer normalização dos valores |
| `state` | `state` — requer compatibilização |
| `dur` | `dur_calculada_s` — calculada |
| `sbytes` | `bytes_toserver` — correspondência candidata |
| `dbytes` | `bytes_toclient` — correspondência candidata |
| `sttl` | Não disponível no CSV de fluxos |
| `service` | Eventos de aplicação — correspondência parcial |
| `Sload` | `sload_bytes_s` — calculada |
| `Dload` | `dload_bytes_s` — calculada |
| `Spkts` | `pkts_toserver` — correspondência candidata |
| `Dpkts` | `pkts_toclient` — correspondência candidata |
| `swin` | Não disponível |
| `stcpb` | Não disponível |
| `dtcpb` | Não disponível |
| `smeansz` | `smeansz_bytes_pkt` — calculada |
| `dmeansz` | `dmeansz_bytes_pkt` — calculada |
| `trans_depth` | Não mapeada |
| `res_bdy_len` | Não mapeada |
| `Stime` | `start` — requer validação semântica |
| `Ltime` | `end` — requer validação semântica |
| `synack` | Não disponível |
| `ackdat` | Não disponível |
| `is_sm_ips_ports` | Não implementada |
| `ct_state_ttl` | Não implementada |
| `Label` | Depende de classificação externa |

A matriz demonstra que nem todas as características do dataset são produzidas diretamente pela implementação atual.

As correspondências candidatas ainda precisam de validação semântica, principalmente nas direções dos fluxos e nas definições de cada atributo.

## 7. Limitações identificadas

Durante os testes, foram identificadas as seguintes limitações:

- Alguns atributos TCP não são exportados atualmente pelo CSV de fluxos.
- Algumas características precisam de engenharia de atributos.
- Os campos `state` e `service` precisam de compatibilização com as definições do dataset.
- O campo `app_protocol` não foi preenchido nos eventos de aplicação analisados; a identificação foi feita por `event_type`.
- A orientação dos campos `toserver` e `toclient` precisa ser compatibilizada com origem e destino do dataset.
- O campo `Label` depende de uma estratégia de classificação ou rotulagem externa.
- Não foi realizada comparação linha a linha entre o tráfego ao vivo e os registros originais do Kaggle, pois são fontes de tráfego diferentes.
- A topologia de rede utilizada no VirtualBox não reproduz necessariamente a configuração original de coleta do dataset.
- As distribuições estatísticas não podem ser consideradas equivalentes apenas pela correspondência dos nomes das colunas.

## 8. Arquivos produzidos

O processamento gerou:

- `transformar_suricata.py`
- `fluxos_suricata.csv`
- `alertas_suricata.csv`
- `eventos_aplicacao_suricata.csv`
- `resumo_eventos.csv`

Os CSVs foram utilizados como evidências durante a validação.

O script e o relatório documentam o processamento e os resultados obtidos. As capturas PCAP foram utilizadas durante os testes, mas não fazem parte dos arquivos previstos para envio ao repositório.

## 9. Conclusão

Os testes demonstraram que a cadeia de captura composta por tcpdump, Suricata e Python está funcionando e consegue produzir informações relevantes do tráfego de rede em tempo real.

Foram verificadas correspondências quantitativas em amostras TCP e UDP, extração de eventos DNS, HTTP e TLS e consistência das fórmulas utilizadas para atributos derivados.

A análise quantitativa identificou 368.017 registros no dataset de referência e 2.220 fluxos na captura do Suricata. Também foram verificadas as distribuições de protocolos, estados, serviços e características numéricas.

As quatro fórmulas analisadas apresentaram zero divergências nos casos calculáveis em ambas as fontes. Isso confirma a consistência aritmética dos atributos derivados, mas não significa que os dois conjuntos tenham distribuições ou valores idênticos.

A matriz de equivalência das 29 colunas permitiu identificar atributos disponíveis, calculáveis, parcialmente correspondentes e ausentes na implementação atual.

**Resultado: equivalência parcialmente validada.**

A implementação atual constitui uma base funcional para a coleta de dados em tempo real. Entretanto, ainda são necessários ajustes e validações semânticas, especialmente na orientação dos fluxos, na compatibilização dos protocolos e estados e na implementação dos atributos ausentes, antes de garantir que o modelo receberá exatamente os mesmos atributos e definições utilizados no treinamento.
