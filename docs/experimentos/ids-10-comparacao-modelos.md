# Comparação de Modelos para NIDS — Tarefa IDS 10

- **Tarefa:** `[IDS 10] Como cientista de dados, quero comparar Random Forest, XGBoost, LightGBM, CatBoost e Isolation Forest com busca de hiperparâmetros, para escolher o melhor modelo.`
- **Frente:** `Frente ML`
- **Prioridade:** `Must` (MoSCoW)
- **Tamanho:** `G (5 pontos)`
- **Semente Global de Reprodutibilidade:** `random_state = 42`
- **Modelos Avaliados:**
  1. **Random Forest** (Ensemble Bagging)
  2. **XGBoost** (Extreme Gradient Boosting com particionamento por histogramas)
  3. **LightGBM** (Light Gradient Boosting Machine com crescimento orientado por folhas)
  4. **CatBoost** (Gradient Boosting com tratamento nativo de atributos categóricos)
  5. **Isolation Forest** (Detector de Anomalias Não-Supervisionado / Novelty Detection)

---

## 1. Critérios de Aceitação da Tarefa

> **Critério Formal:**
> *Dado o mesmo conjunto de teste, quando os modelos são avaliados, então há tabela com Recall, Precisão, F1, PR-AUC e taxa de falsos positivos, e o modelo candidato é justificado.*

Para atender plenamente a todos os requisitos e às melhores práticas de Machine Learning para detecção de intrusão em redes (NIDS), o desenvolvimento foi estruturado em 5 etapas (com extensão comparativa no dataset resumido na Seção 7):
- **Etapa 1:** Definição do Escopo, Higiene de Features e Divisão Estratificada.
- **Etapa 2:** Pipeline de Pré-processamento Livre de Vazamento (*Zero Data Leakage*).
- **Etapa 3:** Estratégia de Busca de Hiperparâmetros (*Hyperparameter Tuning* com validação cruzada).
- **Etapa 4:** Avaliação Padronizada no Mesmo Conjunto de Teste Final.
- **Etapa 5:** Justificativa Técnica do Modelo Candidato (Desempenho Estatístico, Trade-off Supervisionado vs. Anomalia e Latência/Throughput de Inferência).

---

## 2. Etapa 1: Definição do Escopo e Preparação do Conjunto de Dados

### 2.1 Formulação do Problema: Classificação Binária

- **Definição de Alvo (`Label`):**
  - `0`: Tráfego Benigno / Legítimo
  - `1`: Tráfego Anômalo / Ataque
- **Justificativas Técnicas da Decisão:**
  1. **Baseline Comum e Imparcial:** O **Isolation Forest** é estruturalmente um detector de novidade/anomalia (não discrimina categorias de intrusão, apenas avalia o grau de isolamento em relação à normalidade). A formulação binária é a única que permite colocar os 5 modelos sob uma régua métrica estritamente comparável.
  2. **Característica do Dataset:** O dataset de referência consolidado do projeto (`Dataset_completo.csv`, com 368.017 registros) possui apenas o rótulo binário `Label`, não possuindo colunas confiáveis de categorização multiclasse de ataques.
  3. **Escalabilidade Futura:** Caso surja demanda por classificação multiclasse (ex.: DoS, PortScan, BruteForce), os 4 modelos supervisionados poderão ser treinados em subconjunto rotulado em uma tarefa dedicada, mantendo esta baseline binária como fundação consolidada.

### 2.2 Higiene das Features

Para evitar que os modelos aprendessem atalhos e colapsassem quando implantados em rede real:

1. **Remoção de Identificadores e Timestamps de Captura:**
   - Colunas excluídas: `id`, `srcip`, `sport`, `dstip`, `dsport`, `Stime`, `Ltime`.
   - *Justificativa:* IPs de origem/destino, portas e horários de captura causam forte *overfitting* de laboratório (os algoritmos memorizam os IPs dos nós atacantes sintéticos em vez de aprenderem as dinâmicas de fluxo malicioso).
2. **Remoção de Colunas Constantes, Divergentes ou não Reproduzíveis via Suricata (`eve.json`):**
   - Colunas excluídas: `is_sm_ips_ports` (constante 0 em todas as 368.017 linhas), `trans_depth`, `res_bdy_len`, `sttl`, `swin`, `stcpb`, `dtcpb`, `synack`, `ackdat`, `ct_state_ttl` e `service`.
   - *Justificativa:* Conforme documentado no `docs/contracts/features_contract_v0.yaml`, campos como `trans_depth` e `res_bdy_len` contêm URLs e métodos HTTP corrompidos (strings no lugar de inteiros); `sttl`, `swin`, `stcpb` e `dtcpb` só existem em blocos parciais de dados de captura de pacote bruta e não estão presentes no log de fluxo padrão do Suricata (`eve.json`); e `service` apresentava 95,2% de valores sentinela nulos/zerados.
3. **Conjunto Final Consolidado (11 Features):**
   - **Numéricas (9 features de métricas de fluxo):**
     - `dur`: Duração do fluxo em segundos.
     - `sbytes`: Bytes transmitidos da origem para o destino.
     - `dbytes`: Bytes transmitidos do destino para a origem.
     - `Sload`: Taxa de transmissão de bytes por segundo na origem (`sbytes / dur`).
     - `Dload`: Taxa de transmissão de bytes por segundo no destino (`dbytes / dur`).
     - `Spkts`: Contagem de pacotes enviados pela origem.
     - `Dpkts`: Contagem de pacotes enviados pelo destino.
     - `smeansz`: Tamanho médio dos pacotes originados (`sbytes / Spkts`).
     - `dmeansz`: Tamanho médio dos pacotes de retorno (`dbytes / Dpkts`).
   - **Categóricas (2 features normalizadas):**
     - `proto`: Protocolo de transporte/rede normalizado (`TCP`, `UDP`, `ICMP`, `IGMP`, `IPV6-ICMP`, `UNKNOWN`).
     - `state`: Estado da máquina de conexão/fluxo (ex.: `FIN`, `CON`, `INT`, `REQ`, `RST`, `new`, `closed`, `established`, `UNKNOWN`).

### 2.3 Divisão Estratificada (Train / Test Split) e Regra de Isolamento

- **Particionamento:** 80% para Treinamento (`train_ids10.csv`) e 20% para Teste Final (`test_ids10.csv`).
- **Estratificação:** Executada estritamente via `train_test_split(..., test_size=0.20, stratify=y, random_state=42)`.
- **Tabela de Volumetria e Distribuição de Classes:**

| Conjunto | Total de Registros | Benignos (`0`) | Proporção Benignos | Ataques (`1`) | Proporção Ataques |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Dataset Completo** | **368.017** | **31.282** | **8,50%** | **336.735** | **91,50%** |
| **Treino (`train_ids10.csv`)** | **294.413** | **25.026** | **8,50%** | **269.387** | **91,50%** |
| **Teste Final (`test_ids10.csv`)** | **73.604** | **6.256** | **8,50%** | **67.348** | **91,50%** |

> **Regra Pétrea de Blindagem do Teste (*Zero Data Leakage*):**
> O arquivo `test_ids10.csv` permaneceu totalmente isolado e intocado durante a exploração, pré-processamento e busca de hiperparâmetros (Etapas 2 e 3). Ele só foi carregado na Etapa 4 para gerar os resultados finais padronizados.

- **Artefatos Gerados:**
  - Script: `ml/prepara_dados_ids10.py`
  - Manifesto: `docs/metrics/ids10_split_manifest.json`
  - Dados: `data/processed/ids10/train_ids10.csv` e `data/processed/ids10/test_ids10.csv`

---

## 3. Etapa 2: Pipeline de Pré-processamento Livre de Vazamento (*Data Leakage*)

### 3.1 Prevenção de Data Leakage via Encapsulamento em `Pipeline`

Se transformadores estatísticos (como imputadores pela mediana ou moda) fossem ajustados sobre todo o dataset antes da validação cruzada, haveria contaminação de informações entre treino e teste/validação.
Para eliminar qualquer vazamento:
1. O fluxo de tratamento foi encapsulado em objetos `Pipeline` e `ColumnTransformer` do Scikit-Learn.
2. Cada estimador interno aprende parâmetros (`fit`) **estritamente dentro das amostras de treino de cada fold** e apenas aplica a transformação (`transform`) nos conjuntos de validação ou teste.

### 3.2 Estratégias de Imputação e Codificação Específicas por Modelo

- **Imputação Numérica:** `SimpleImputer(strategy="median")` — escolhida pela robustez a *outliers* extremos comuns em volumes de bytes e taxas de pacotes em tráfego de rede.
- **Imputação Categórica:** `SimpleImputer(strategy="most_frequent")` — preenchimento pela moda das categorias observadas no treino.
- **Codificação Categórica por Modelo:**
  - **Random Forest & Isolation Forest:** `OneHotEncoder(handle_unknown="ignore", sparse_output=False)` — expande as categorias ortogonalmente para criar partições contínuas nas árvores.
  - **XGBoost & LightGBM:** `OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1, encoded_missing_value=-1)` — preserva a eficiência de memória e aproveita a capacidade nativa dos algoritmos de criar partições numéricas inteiras sem explosão dimensional.
  - **CatBoost:** Imputação via `preparar_dados_catboost` repassando `cat_features=['proto', 'state']` diretamente ao estimador nativo, que aplica ordenação de estatísticas de alvo (*Ordered Target Statistics*), minimizando o risco de *overfitting* de variáveis categóricas.

### 3.3 Tratamento de Desbalanceamento com Pesos Nativos (Sem SMOTE Pré-Split)

- **Por que não usar SMOTE:** O SMOTE interpola vetores sintéticos contínuos no espaço euclidiano, o que em NIDS pode gerar combinações inválidas no protocolo TCP/IP (ex.: flags inconsistentes com volumes de pacotes) e, se executado antes do particionamento, causa vazamento severo de amostras sintéticas.
- **Solução Adotada (Balanceamento Nativo nos Estimadores):**
  - **Random Forest:** `class_weight="balanced"` — ajusta o peso das impurezas inversamente à frequência das classes.
  - **XGBoost & LightGBM:** `scale_pos_weight = N_neg / N_pos` calculado dinamicamente no treino ($25.026 / 269.387 \approx 0,0929$ no completo), penalizando adequadamente os erros na classe majoritária/minoritária.
  - **CatBoost:** `auto_class_weights="Balanced"`.

### 3.4 Protocolo Semi-Supervisionado para o Isolation Forest (*Novelty Detection*)

- **Princípio Operacional:** O Isolation Forest constrói árvores binárias aleatórias; instâncias anômalas sofrem menos partições para serem isoladas (menor profundidade média na árvore).
- **Treinamento Restrito aos Registros Benignos (`y_train == 0`):** O modelo aprende a delimitar a fronteira de normalidade do tráfego legítimo, permitindo detectar qualquer intrusão como desvio/novidade sem depender de assinaturas prévias.
- **Inversão de Sinal para PR-AUC:** Como a função `decision_function(X)` retorna valores mais negativos para maiores graus de anomalia, o score foi invertido (`score = -decision_function(X)`), permitindo avaliar a métrica `average_precision_score(y_test, score)` com a classe positiva (`1 = ataque`).

- **Artefatos Gerados:**
  - Módulo de Pipelines: `ml/pipeline_ids10.py`

---

## 4. Etapa 3: Busca de Hiperparâmetros (*Hyperparameter Tuning*)

### 4.1 Metodologia de Sintonia Fina

- **Validação Cruzada:** `StratifiedKFold(n_splits=5, shuffle=True, random_state=42)` — garante que cada fold preserve a proporção das classes do recorte de treino.
- **Métrica Alvo de Otimização:** **PR-AUC (`average_precision`)** — em problemas de NIDS desbalanceados, a ROC-AUC pode ser enganosamente alta devido à dominância de uma das classes. A curva Precision-Recall concentra-se estritamente no compromisso entre Recall (detectar ataques) e Precisão (evitar alertas falsos).
- **Estratégia de Busca:** `RandomizedSearchCV` com $N=8$ iterações por modelo e amostragem estratificada controlada (60.000 amostras no dataset completo) para viabilizar a execução de 5 modelos em 5 folds sem gargalo térmico ou de memória.

### 4.2 Espaços de Busca e Melhores Hiperparâmetros Encontrados

Os resultados da busca obtidos e persistidos em `docs/metrics/ids10_tuning_results.json`:

| Algoritmo | Espaço de Hiperparâmetros Explorados | Melhores Hiperparâmetros Selecionados | PR-AUC CV ($k=5$) | Tempo Tuning (s) |
| :--- | :--- | :--- | :---: | :---: |
| **Random Forest** | `n_estimators`: [100, 150, 200, 300]<br>`max_depth`: [10, 20, None]<br>`min_samples_split`: [2, 5, 10]<br>`max_features`: ['sqrt', 'log2'] | `n_estimators=200`, `max_depth=10`, `min_samples_split=5`, `max_features='log2'` | **0,9968** | 68,09 s |
| **XGBoost** | `n_estimators`: [100, 200, 300, 400]<br>`max_depth`: [4, 6, 8]<br>`learning_rate`: [0.03, 0.1, 0.2]<br>`subsample`: [0.8, 1.0]<br>`colsample_bytree`: [0.8, 1.0] | `n_estimators=200`, `max_depth=8`, `learning_rate=0.03`, `subsample=1.0`, `colsample_bytree=0.8` | **0,9968** | 18,89 s |
| **LightGBM** | `n_estimators`: [100, 200, 300, 400]<br>`num_leaves`: [31, 63, 127]<br>`learning_rate`: [0.03, 0.1, 0.2]<br>`subsample_for_bin`: [20k, 50k, 100k] | `n_estimators=200`, `num_leaves=31`, `learning_rate=0.03`, `subsample_for_bin=50000` | **0,9968** | 39,83 s |
| **CatBoost** | `iterations`: [200, 300, 400, 500]<br>`depth`: [4, 6, 8]<br>`learning_rate`: [0.03, 0.1] | `iterations=200`, `depth=8`, `learning_rate=0.03` | **0,9968** | 396,41 s |
| **Isolation Forest** | `n_estimators`: [100, 150, 200, 300]<br>`max_samples`: ['auto', 256, 512]<br>`contamination`: ['auto', 0.05, 0.085, 0.1] | `n_estimators=300`, `max_samples=512`, `contamination=0.05` | **0,9740** | 49,40 s |

- **Artefatos Gerados:**
  - Script de busca: `ml/busca_hiperparametros_ids10.py`
  - Registro de hiperparâmetros: `docs/metrics/ids10_tuning_results.json`
---

## 5. Etapa 4: Avaliação Padronizada no Mesmo Conjunto de Teste

Com os melhores hiperparâmetros selecionados na validação cruzada, os 5 modelos foram treinados e avaliados **no mesmo conjunto de teste final e intocado** (`test_ids10.csv`, com 73.604 instâncias).

### 5.1 Tabela Comparativa Consolidada de Métricas


| Modelo | Recall | Precisão | F1-Score | PR-AUC | FPR (%) | Tempo Inferência (s) | Latência ($\mu$s/fluxo) | Tempo Treino (s) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest** | 0,9807 | 0,9930 | 0,9868 | **0,9966** | 7,4329% | 0,7761 s | 10,54 $\mu$s | 2,53 s |
| **XGBoost** | 0,9787 | **0,9931** | 0,9858 | 0,9965 | 7,3050% | 0,3950 s | 5,37 $\mu$s | **0,86 s** |
| **LightGBM** | **0,9809** | **0,9931** | **0,9870** | 0,9965 | 7,3849% | 0,8939 s | 12,14 $\mu$s | 0,89 s |
| **CatBoost** | 0,9754 | **0,9931** | 0,9842 | 0,9965 | **7,2570%** | **0,1218 s** | **1,65 $\mu$s** | 8,29 s |
| **Isolation Forest** | 0,1195 | 0,9663 | 0,2127 | 0,9737 | 4,4917% | 1,4962 s | 20,33 $\mu$s | 1,58 s |

*Notas:*
- $\text{Recall} = \frac{TP}{TP + FN}$ (sensibilidade de captura de ataques).
- $\text{Precisão} = \frac{TP}{TP + FP}$ (confiabilidade dos alertas disparados).
- $\text{F1-Score} = 2 \cdot \frac{\text{Precisão} \cdot \text{Recall}}{\text{Precisão} + \text{Recall}}$.
- $\text{PR-AUC} = \text{Área sob a curva Precision-Recall (Average Precision)}$.
- $\text{Taxa de Falsos Positivos (FPR)} = \frac{FP}{FP + TN}$ (proporção de fluxos benignos que geram alarme falso).
- $\text{Latência por fluxo}$ calculada sobre as 73.604 amostras do teste em CPU.

### 5.2 Matrizes de Confusão no Teste Final ($N = 73.604$)

- **Random Forest:** $TN = 5.791$, $FP = 465$, $FN = 1.301$, $TP = 66.047$
- **XGBoost:** $TN = 5.799$, $FP = 457$, $FN = 1.436$, $TP = 65.912$
- **LightGBM:** $TN = 5.794$, $FP = 462$, $FN = 1.283$, $TP = 66.065$
- **CatBoost:** $TN = 5.802$, $FP = 454$, $FN = 1.660$, $TP = 65.688$
- **Isolation Forest:** $TN = 5.975$, $FP = 281$, $FN = 59.298$, $TP = 8.050$

### 5.3 Evidências Visuais Geradas

Os artefatos gráficos gerados na avaliação consolidam o comportamento de cada estimador:
1. **Curvas Precision-Recall:** `docs/metrics/ids10_precision_recall_curves.png` — demonstra a sobreposição quase perfeita das curvas dos 4 modelos supervisionados no topo direito ($PR\text{-}AUC \approx 0,9965$), e a curva do Isolation Forest sustentando $PR\text{-}AUC = 0,9737$.
2. **Painel de Matrizes de Confusão:** `docs/metrics/ids10_confusion_matrices.png` — ilustra a distribuição comparativa dos acertos e erros em cada quadrante.

- **Artefatos da Etapa 4:**
  - Script: `ml/avalia_modelos_ids10.py`
  - Tabela CSV: `docs/metrics/ids10_avaliacao_teste.csv`
  - Relatório JSON: `docs/metrics/ids10_avaliacao_teste.json`

---

## 6. Etapa 5: Justificativa Técnica do Modelo Candidato

A escolha do modelo ideal para o sistema NIDS do projeto apoia-se em três pilares fundamentais:

### 6.1 Pilar 1: Desempenho Estatístico e Eficácia de Detecção

- **Precisão e PR-AUC Praticamente Empatados:** Todos os quatro modelos supervisionados atingiram uma Precisão de **99,31%** e PR-AUC entre **0,9965 e 0,9966**, demonstrando altíssima capacidade discriminativa no ranking de probabilidades de intrusão.
- **Liderança em Recall e F1-Score:** O **LightGBM** obteve o melhor desempenho estatístico global, com Recall de **98,09%** (detectou 66.065 de 67.348 ataques no teste) e F1-Score de **0,9870**, seguido muito de perto pelo **Random Forest** (Recall de 98,07% e F1 de 0,9868) e pelo **XGBoost** (Recall de 97,87% e F1 de 0,9858).
- **Taxa de Falsos Positivos (FPR):** Em ambientes de produção de NIDS, manter o FPR baixo é indispensável para combater a fadiga de alertas (*alert fatigue*) dos operadores de SOC. Entre os supervisionados, o **CatBoost** obteve o menor FPR (**7,2570%**), gerando 454 falsos positivos contra 457 do XGBoost, 462 do LightGBM e 465 do Random Forest.

### 6.2 Pilar 2: Trade-off Supervisionado vs. Análise de Anomalias (Isolation Forest)

- **Por que os Supervisionados Dominam o Cenário de Teste:** Os algoritmos supervisionados (*Gradient Boosted Trees* e *Random Forest*) aprenderam com precisão as assinaturas estatísticas dos fluxos de ataque rotulados na base, permitindo separar tráfego malicioso e legítimo com sensibilidade superior a 97,5%.
- **O Comportamento do Isolation Forest:**
  - O modelo alcançou um PR-AUC notável de **0,9737**, provando que o ranking contínuo de pontuações de anomalia funciona satisfatoriamente.
  - Entretanto, na predição binária discreta (usando o limiar padrão derivado de `contamination=0.05`), o Recall despencou para **11,95%**, gerando 59.298 falsos negativos.
  - *Razão técnica:* O dataset de teste possui 91,5% de tráfego de ataque. O Isolation Forest, ao ser treinado apenas com os dados benignos para atuar como detector de novidades, assume por construção uma taxa de anomalias baixa; no limiar estático, apenas os ataques volumétricos mais extremos foram rotulados como intrusão.
- **Papel Arquitetural do Isolation Forest:** O Isolation Forest não deve ser utilizado como classificador de linha de frente individual para este tráfego conhecido, mas constitui uma **camada complementar inestimável (Defesa em Profundidade)** para detectar ataques de dia zero (*zero-day*) e anomalias desconhecidas que contornam as assinaturas aprendidas pelos modelos supervisionados.

### 6.3 Pilar 3: Custo Computacional, Latência e Throughput de Inferência em Tempo Real

No contexto do PET-IDS, o modelo de Machine Learning receberá eventos de fluxo oriundos do extrator do Suricata e deverá tomar decisões em tempo real ou quase real:

1. **Velocidade de Inferência Incomparável do CatBoost:**
   - O **CatBoost** realizou a inferência das 73.604 conexões de teste em apenas **0,1218 segundos**, correspondendo a uma latência de **1,65 microssegundos por fluxo** ($\approx 0,001655\text{ ms}$).
   - Isso equivale a um throughput de aproximadamente **604.000 predições por segundo em um único núcleo de CPU**.
   - Comparativamente, o CatBoost foi **3,2x mais rápido que o XGBoost** (0,3950 s / 5,37 $\mu$s), **6,4x mais rápido que o Random Forest** (0,7761 s / 10,54 $\mu$s), **7,3x mais rápido que o LightGBM** (0,8939 s / 12,14 $\mu$s) e **12,3x mais rápido que o Isolation Forest** (1,4962 s / 20,33 $\mu$s).
2. **Estrutura de Árvores Simétricas (*Oblivious Trees*):**
   - A razão para essa superioridade em velocidade reside na arquitetura de árvores de decisão balanceadas e simétricas do CatBoost, que são avaliadas via instruções de tabela de consulta (*lookup table*) altamente vetorizadas em hardware, consumindo mínima sobrecarga de CPU e memória RAM durante o desempacotamento de lotes.
3. **Custo de Treinamento vs. Inferência:**
   - Embora o CatBoost demande mais tempo na etapa de treinamento (8,29 s vs 0,86 s do XGBoost e 0,89 s do LightGBM), o treinamento é um processo offline/periódico, enquanto a inferência é um processo online contínuo e bloqueante no pipeline de telemetria.

### 6.4 Conclusão e Indicação Formal do Modelo Candidato

Considerando a matriz de decisão multidimensional:

1. **Modelo Candidato Vencedor para Produção:** **CatBoost**
   - **Justificativa:** No domínio de NIDS operacional em tempo real, uma diferença de 0,55% de Recall em relação ao topo (97,54% vs 98,09%) é amplamente compensada por:
     - **Tempo de inferência 7,3x menor** que o LightGBM (1,65 $\mu$s por fluxo), viabilizando inspeção de tráfego de alta taxa sem criar fila ou saturação de CPU.
     - **Menor taxa de falsos positivos (FPR = 7,26%)** entre todos os modelos supervisionados, reduzindo o custo operacional de alarmes falsos para a equipe de resposta a incidentes.
     - Robustez nativa no tratamento de variáveis categóricas de protocolo e estado de rede.

2. **Modelo Alternativo de Alto Desempenho Estatístico:** **LightGBM**
   - Permanece formalmente registrado como o melhor estimador quando o critério de seleção for puramente a maximização de taxa de detecção (maior Recall = 98,09% e maior F1-Score = 0,9870), com treinamento ultrarrápido (0,89 s), sendo a principal opção caso a inferência ocorra em lotes assíncronos em um serviço dedicado de backend.

---

## 7. Extensão Comparativa no Dataset Resumido (`--dataset resumido`)

Para validar se um recorte menor e mais balanceado altera o comportamento dos modelos ou justifica trocar o candidato da IDS 10, todo o fluxo (`prepara_dados_ids10.py`, `pipeline_ids10.py`, `busca_hiperparametros_ids10.py` e `avalia_modelos_ids10.py`) foi executado em 100% do `Dataset_resumido.csv` (55.826 registros: 44.660 de treino e 11.166 de teste, com 52,93% de ataques e 47,07% de benignos, `scale_pos_weight = 0,8895`).

### 7.1 Resultados da Busca de Hiperparâmetros (`ids10_resumido_tuning_results.json`)

| Algoritmo | Melhores Hiperparâmetros Selecionados | PR-AUC CV ($k=5$) | Tempo Tuning (s) |
| :--- | :--- | :---: | :---: |
| **Random Forest** | `n_estimators=200`, `max_depth=10`, `min_samples_split=5`, `max_features='log2'` | **0,9725** | 71,40 s |
| **XGBoost** | `n_estimators=200`, `max_depth=8`, `learning_rate=0.03`, `subsample=1.0`, `colsample_bytree=0.8` | **0,9724** | 17,50 s |
| **LightGBM** | `n_estimators=200`, `num_leaves=31`, `learning_rate=0.03`, `subsample_for_bin=500000` | **0,9724** | 30,00 s |
| **CatBoost** | `iterations=200`, `depth=8`, `learning_rate=0.10` | **0,9724** | 293,80 s |
| **Isolation Forest** | `n_estimators=200`, `max_samples=512`, `contamination='auto'` | **0,9209** | 56,60 s |

### 7.2 Avaliação no Conjunto de Teste Resumido ($N = 11.166$)

| Modelo | Recall | Precisão | F1-Score | PR-AUC | FPR (%) | Tempo Inferência (s) | Latência (ms/fluxo) | Tempo Treino (s) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest** | 0,9321 | **0,9887** | **0,9596** | **0,9722** | **1,1986%** | 0,2082 s | 0,018642 ms | 2,72 s |
| **XGBoost** | 0,9323 | 0,9885 | **0,9596** | 0,9721 | 1,2177% | 0,0699 s | 0,006256 ms | 0,70 s |
| **LightGBM** | **0,9325** | 0,9880 | 0,9594 | 0,9720 | 1,2747% | 0,1291 s | 0,011566 ms | **0,69 s** |
| **CatBoost** | 0,9323 | 0,9883 | 0,9595 | 0,9721 | 1,2367% | **0,0278 s** | **0,002486 ms** | 6,42 s |
| **Isolation Forest** | 0,9274 | 0,9633 | 0,9450 | 0,9257 | 3,9764% | 0,2894 s | 0,025914 ms | 0,98 s |

- **Artefatos Gerados:**
  - Manifesto e splits: `docs/metrics/ids-10/splits/ids10_resumido_split_manifest.json` e `data/processed/ids10_resumido/`
  - Hiperparâmetros: `docs/metrics/ids-10/tuning/ids10_resumido_tuning_results.json`
  - Avaliação e gráficos: `docs/metrics/ids-10/avaliacao/ids10_resumido_avaliacao_teste.csv`, `docs/metrics/ids-10/avaliacao/ids10_resumido_avaliacao_teste.json`, `docs/metrics/ids-10/avaliacao/ids10_resumido_precision_recall_curves.png` e `docs/metrics/ids-10/avaliacao/ids10_resumido_confusion_matrices.png`

### 7.3 Impacto na Decisão do Modelo: Justifica Mudar?

**Não justifica trocar o modelo candidato.** Os quatro modelos supervisionados permanecem praticamente empatados em desempenho estatístico no teste resumido (F1 entre 0,9594 e 0,9596, Recall entre 0,9321 e 0,9325, Precisão entre 0,9880 e 0,9887 e PR-AUC entre 0,9720 e 0,9722), mantendo a mesma leitura arquitetural da Seção 6:

- **CatBoost segue como principal candidato para inferência em tempo real / baixa latência:** mesmo no lote menor de 11.166 fluxos, o CatBoost foi o mais rápido na inferência (0,0278 s / 0,002486 ms/fluxo, cerca de 2,5x mais rápido que o XGBoost e 4,6x mais rápido que o LightGBM), mantendo FPR baixo (1,2367%) e alto F1 (0,9595).
- **Queda expressiva do FPR nos supervisionados reforça a leitura sobre desbalanceamento:** com ~47,1% de registros benignos no dataset resumido (contra 8,5% no completo), o FPR dos supervisionados cai de ~7,26%–7,43% para 1,20%–1,27%, mostrando que o FPR mais alto no dataset completo era fortemente amplificado pela raridade da classe benigna naquele recorte.
- **Ganho do Isolation Forest no recorte balanceado:** no dataset resumido, o Isolation Forest passa de F1 0,2127 (Recall 0,1195) para F1 0,9450 (Recall 0,9274, Precisão 0,9633, FPR 3,9764%), mas ainda fica atrás dos supervisionados em F1 e PR-AUC (0,9257) e apresenta a maior latência de inferência (0,025914 ms/fluxo), confirmando seu papel como complemento e não substituto principal.
- **LightGBM permanece como alternativa de alto throughput de treino / foco em Recall:** lidera discretamente o Recall no teste resumido (0,9325) com treino rápido (0,69 s), sendo a opção natural caso a prioridade seja maximizar Recall em pipelines em lote.