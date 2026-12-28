# IDS 22 — Seleção de limiar e análise de ataques não detectados

## Objetivo

Selecionar um limiar de classificação para reduzir falsos negativos, considerando o custo relativo de ataques não detectados e falsos alarmes. A análise também identifica padrões presentes nos registros de ataque classificados incorretamente como benignos.

## Metodologia

- **Modelo:** Random Forest.
- **Parâmetros:** 200 árvores, `min_samples_split=5`, `max_features=log2` e `max_depth=10`.
- **Estado aleatório:** 42.
- **Dados:** conjunto de treinamento preparado pela IDS 10 (`train_ids10.csv`).
- **Divisão:** 80% para treinamento interno e 20% para validação, com estratificação das classes.
- **Conjunto de teste:** `test_ids10.csv` não foi utilizado na seleção do limiar.
- **Regra de classificação:** score maior ou igual ao limiar é classificado como ataque.

O modelo foi treinado na partição interna de treinamento. Os limiares foram avaliados exclusivamente na partição de validação.

A seleção considera os scores distintos, os limites convencionais e um valor imediatamente acima do maior score, permitindo avaliar também o cenário em que nenhum registro é classificado como ataque.

## Hipótese de custos

Foi adotada uma proporção provisória:

| Erro | Custo |
|---|---:|
| Falso negativo (FN) | 5 |
| Falso positivo (FP) | 1 |

O custo total é calculado por:

`Custo = (5 × FN) + (1 × FP)`

A proporção 5:1 é uma hipótese inicial de trabalho, não uma regra previamente definida pela equipe. Deve ser validada com os responsáveis pelo projeto.

O limiar escolhido minimiza o custo total. Em caso de empate, são priorizados menor número de falsos negativos, maior recall e maior limiar.

## Resultados

Foram avaliados 58.883 registros de validação, sendo 53.878 ataques e 5.005 registros benignos.

| Indicador | Resultado |
|---|---:|
| Limiar escolhido | 0,05413271733101863 |
| Verdadeiros negativos (TN) | 4.180 |
| Falsos positivos (FP) | 825 |
| Falsos negativos (FN) | 334 |
| Verdadeiros positivos (TP) | 53.544 |
| Recall | 99,38% |
| Precisão | 98,48% |
| Taxa de falsos positivos | 16,48% |
| Custo total | 2.495 |
| Limiares avaliados | 691 |

O resultado representa um compromisso entre a redução de ataques não detectados e o aumento de falsos alarmes. A taxa de falsos positivos deve ser considerada na avaliação operacional do modelo.

## Análise de sensibilidade dos custos

Foram comparadas diferentes proporções de custo entre falsos negativos e falsos positivos, mantendo os mesmos dados de validação e os scores do modelo.

| Proporção FN:FP | Limiar | FP | FN | Recall | Taxa de FP | Custo |
|---|---:|---:|---:|---:|---:|---:|
| 1:1 | 0,195657 | 447 | 616 | 98,86% | 8,93% | 1.063 |
| 2:1 | 0,071595 | 809 | 338 | 99,37% | 16,16% | 1.485 |
| 5:1 | 0,054133 | 825 | 334 | 99,38% | 16,48% | 2.495 |
| 10:1 | 0,012497 | 4.122 | 0 | 100,00% | 82,36% | 4.122 |

A comparação demonstra que aumentar o custo atribuído aos ataques não detectados tende a reduzir os falsos negativos, mas pode elevar significativamente os falsos positivos.

Na proporção 10:1, nenhum ataque da validação deixou de ser detectado, porém 82,36% dos registros benignos foram classificados incorretamente como ataques.

A proporção 5:1 permanece como hipótese provisória. A escolha definitiva depende da avaliação da equipe sobre o impacto operacional de cada tipo de erro.

## Relatório de ataques não detectados

O arquivo `ids22_ataques_nao_detectados.csv` contém os 334 registros de ataque que receberam score inferior ao limiar escolhido.

Cada registro apresenta:
- Índice da linha no conjunto `train_ids10.csv`, preservado na divisão interna;
- Características disponíveis do fluxo;
- Score atribuído pelo modelo;
- Limiar selecionado;
- Motivo da não detecção.

O índice `indice_validacao` não representa um identificador original do fluxo nem uma posição na partição de validação. É o índice herdado do dataframe carregado a partir de `train_ids10.csv`.

O dataset preparado contém somente o rótulo binário (`Label`: benigno ou ataque), sem identificação da categoria ou do tipo específico de ataque. Por isso, não é possível atribuir nomes ou causas específicas aos ataques perdidos.

## Investigação dos erros por protocolo

A análise dos resultados de validação identificou um padrão relevante entre os ataques não detectados:

- Os 334 falsos negativos são registros TCP.
- Todos os 334 apresentam valor zero nas nove variáveis numéricas analisadas.
- Os 334 registros possuem score de ataque inferior ao limiar selecionado.
- Entre os ataques UDP com as nove variáveis numéricas zeradas, os 84 registros foram detectados.
- Entre os registros benignos TCP com esse mesmo padrão numérico, 3.275 foram analisados e nenhum foi classificado incorretamente como ataque.
- Entre os registros benignos UDP com o padrão numérico zerado, 17 foram analisados e todos foram classificados como ataques.

Os resultados indicam que o padrão numérico zerado, isoladamente, não explica os erros. O protocolo também está associado a diferenças no comportamento das previsões.

Essa observação não comprova uma causa específica para as falhas. A identificação das categorias de ataque e a investigação de sua origem dependem de informações adicionais não disponíveis no dataset preparado.

## Arquivos gerados

- `ids22_threshold_metrics.json`: parâmetros, hipótese de custos, limiar escolhido e métricas.
- `ids22_ataques_nao_detectados.csv`: registros de ataques não detectados.
- `ids22_analise_sensibilidade.csv`: comparação dos resultados para diferentes proporções de custos.
- `ids22_analise_sensibilidade.json`: resultados detalhados da análise de sensibilidade.
- `ids22_erros_por_protocolo.csv`: relatório auxiliar local da investigação por protocolo, não versionado por conter registros individuais da validação.
- `README.md`: documentação da metodologia, resultados e limitações.

## Limitações e próximos passos

1. Validar com a equipe a proporção de custos FN:FP adotada.
2. Avaliar se a taxa de falsos positivos é aceitável para o cenário de uso.
3. Investigar, com dados mais detalhados, os ataques TCP que apresentam todas as variáveis numéricas zeradas.
4. Após a definição da metodologia e do limiar, realizar avaliação final independente no conjunto de teste, sem utilizá-lo para ajustar o limiar.
5. Caso sejam disponibilizados rótulos mais detalhados, ampliar a análise para identificar categorias específicas de ataques não detectados.

