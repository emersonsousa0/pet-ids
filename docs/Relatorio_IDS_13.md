# IDS 13 --- Relatório de Equivalência entre Dataset e Captura em Tempo Real

## 1. Objetivo

Verificar a equivalência entre as colunas do dataset utilizado no
projeto e os dados produzidos pela cadeia de captura composta por
tcpdump, Suricata e scripts Python.

O objetivo é identificar quais atributos podem ser obtidos em tempo
real, quais precisam ser calculados e quais ainda necessitam de
implementação ou compatibilização.

## 2. Ambiente utilizado

-   Sistema operacional: Ubuntu 24.04.
-   Ambiente virtualizado: VirtualBox.
-   Ferramenta de captura: tcpdump 4.99.6.
-   Sistema de detecção: Suricata 8.0.3.
-   Analisador de tráfego: TShark 4.6.4.
-   Linguagem de programação: Python 3.
-   Interface monitorada: `enp0s3`.
-   Arquivo de entrada do processamento: `/var/log/suricata/eve.json`.

## 3. Dataset analisado

Foi utilizado o arquivo `Dataset_completo.csv`, do dataset
disponibilizado no Kaggle.

Características identificadas:

-   368.017 registros.
-   29 colunas.
-   32.279 registros com duração positiva.
-   335.738 registros com duração igual a zero.
-   Nenhum registro com duração negativa.

As colunas representam informações de endereços IP, portas, protocolos,
estado das conexões, duração, bytes, pacotes, características TCP e
classificação dos registros.

## 4. Implementação da coleta

Foi desenvolvido o script `transformar_suricata.py`, responsável por
processar os eventos registrados pelo Suricata no arquivo `eve.json`.

O script gera quatro arquivos CSV:

-   `fluxos_suricata.csv`: informações dos fluxos de rede.
-   `alertas_suricata.csv`: informações dos alertas.
-   `eventos_aplicacao_suricata.csv`: informações dos eventos DNS, HTTP
    e TLS.
-   `resumo_eventos.csv`: quantidade de eventos por tipo.

Na execução analisada, foram obtidos:

  Resultado                 Quantidade
  ----------------------- ------------
  Fluxos                         2.220
  Alertas                          124
  Eventos de aplicação           2.446
  Tipos de eventos                   9
  Linhas JSON inválidas              2

## 5. Testes realizados

### 5.1. Comparação entre tcpdump e Suricata

Foram realizadas capturas de tráfego com tcpdump e comparações com os
registros de fluxo do Suricata.

-   Foi confirmada correspondência de pacotes e bytes em uma conexão TCP
    analisada.
-   Foram analisadas 13 conversas UDP, com correspondência quantitativa
    após o alinhamento das direções do tráfego.
-   A captura controlada registrou 220 pacotes, sem perdas informadas
    pelo tcpdump.

Os resultados demonstram correspondência nas amostras verificadas, não
equivalência de todas as conexões.

### 5.2. Validação das fórmulas

Foram verificadas as seguintes fórmulas:

-   `Sload = sbytes / dur`
-   `Dload = dbytes / dur`
-   `smeansz = sbytes / Spkts`
-   `dmeansz = dbytes / Dpkts`

No CSV do Suricata, foram identificados:

-   2.162 fluxos com duração positiva.
-   58 fluxos com duração zero.
-   Nenhuma divergência nas verificações aritméticas de Sload e Dload
    para os fluxos com duração positiva.
-   Nenhuma divergência nas verificações aritméticas de smeansz e
    dmeansz para os casos com resultado calculável.

No dataset Kaggle, as fórmulas de Sload e Dload também foram verificadas
nos 32.279 registros com duração positiva.

Essas verificações confirmam a consistência dos cálculos, mas não
comprovam, isoladamente, a equivalência semântica de todos os atributos
entre as duas fontes.

### 5.3. Eventos DNS, HTTP e TLS

A extração dos eventos de aplicação foi verificada.

Distribuição encontrada:

  Tipo de evento     Quantidade
  ---------------- ------------
  DNS                     1.886
  TLS                       416
  HTTP                      144
  **Total**           **2.446**

Foram conferidos campos como nomes consultados no DNS, tipos de
consulta, métodos HTTP, códigos de resposta, SNI e versões TLS.

## 6. Matriz de equivalência das 29 colunas

  Coluna do Kaggle    Campo correspondente ou situação
  ------------------- ------------------------------------------------
  `srcip`             `src_ip`
  `sport`             `src_port`
  `dstip`             `dest_ip`
  `dsport`            `dest_port`
  `proto`             `proto`
  `state`             `state` --- requer compatibilização
  `dur`               `dur_calculada_s` --- calculada
  `sbytes`            `bytes_toserver` --- correspondência candidata
  `dbytes`            `bytes_toclient` --- correspondência candidata
  `sttl`              Não disponível no CSV de fluxos
  `service`           `app_protocol` --- correspondência parcial
  `Sload`             `sload_bytes_s` --- calculada
  `Dload`             `dload_bytes_s` --- calculada
  `Spkts`             `pkts_toserver` --- correspondência candidata
  `Dpkts`             `pkts_toclient` --- correspondência candidata
  `swin`              Não disponível
  `stcpb`             Não disponível
  `dtcpb`             Não disponível
  `smeansz`           `smeansz_bytes_pkt` --- calculada
  `dmeansz`           `dmeansz_bytes_pkt` --- calculada
  `trans_depth`       Não mapeada
  `res_bdy_len`       Não mapeada
  `Stime`             `start` --- requer validação semântica
  `Ltime`             `end` --- requer validação semântica
  `synack`            Não disponível
  `ackdat`            Não disponível
  `is_sm_ips_ports`   Não implementada
  `ct_state_ttl`      Não implementada
  `Label`             Depende de classificação externa

A correspondência entre campos não significa necessariamente que seus
valores e definições sejam idênticos. Os atributos classificados como
candidatos ainda precisam de validação semântica.

## 7. Limitações identificadas

Durante os testes, foram identificadas as seguintes limitações:

-   Alguns atributos TCP não são exportados atualmente pelo CSV de
    fluxos.
-   Algumas características precisam de engenharia de atributos.
-   Os campos `state` e `service` precisam de compatibilização com as
    definições do dataset.
-   O campo `Label` depende de uma estratégia de classificação ou
    rotulagem externa.
-   Não foi realizada comparação linha a linha entre o tráfego ao vivo e
    os registros originais do Kaggle, pois são fontes de tráfego
    diferentes.
-   A topologia de rede utilizada no VirtualBox não reproduz
    necessariamente a configuração original de coleta do dataset.

## 8. Arquivos produzidos

O processamento gerou:

-   `transformar_suricata.py`
-   `fluxos_suricata.csv`
-   `alertas_suricata.csv`
-   `eventos_aplicacao_suricata.csv`
-   `resumo_eventos.csv`

Os CSVs foram utilizados como evidências durante a validação.

## 9. Conclusão

Os testes demonstraram que a cadeia de captura composta por tcpdump,
Suricata e Python está funcionando e consegue produzir informações
relevantes do tráfego de rede em tempo real.

Foram verificadas correspondências quantitativas em amostras TCP e UDP,
extração de eventos DNS, HTTP e TLS e consistência das fórmulas
utilizadas para atributos derivados.

A análise das 29 colunas permitiu identificar atributos disponíveis,
calculáveis, parcialmente correspondentes e ausentes na implementação
atual.

**Resultado: equivalência parcialmente validada.**

A implementação atual constitui uma base para a coleta de dados em tempo
real, mas ainda são necessários ajustes e validações semânticas antes de
garantir que o modelo receberá exatamente os mesmos atributos e
definições utilizados no treinamento.
