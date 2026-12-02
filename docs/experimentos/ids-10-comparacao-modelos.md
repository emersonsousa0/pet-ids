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

Para atender plenamente a todos os requisitos, garantir rastreabilidade entre os recortes de dados utilizados no projeto (`Dataset_completo.csv` e `Dataset_resumido.csv`) e seguir as melhores práticas de Machine Learning para detecção de intrusão em redes (NIDS), o desenvolvimento foi estruturado em 5 etapas principais (Seções 2 a 6 para o **Dataset Completo**) acrescidas de uma extensão comparativa no **Dataset Resumido** (Seção 7) e de um guia de reprodutibilidade (Seção 8):

- **Etapa 1:** Definição do Escopo, Higiene de Features e Divisão Estratificada.
- **Etapa 2:** Pipeline de Pré-processamento Livre de Vazamento (*Zero Data Leakage*).
- **Etapa 3:** Estratégia de Busca de Hiperparâmetros (*Hyperparameter Tuning* com validação cruzada).
- **Etapa 4:** Avaliação Padronizada no Mesmo Conjunto de Teste Final.
- **Etapa 5:** Justificativa Técnica do Modelo Candidato (Desempenho Estatístico Conjunto, Trade-off Supervisionado vs. Anomalia e Latência/Throughput de Inferência).

---

## 2. Etapa 1: Definição do Escopo e Preparação do Conjunto de Dados

### 2.1 Formulação do Problema: Classificação Binária

- **Definição de Alvo (`Label`):**
  - `0`: Tráfego Benigno / Legítimo
  - `1`: Tráfego Anômalo / Ataque
- **Justificativas Técnicas da Decisão:**
  1. **Baseline Comum e Imparcial:** O **Isolation Forest** é estruturalmente um detector de novidade/anomalia (não discrimina categorias de intrusão, apenas avalia o grau de isolamento em relação à normalidade). A formulação binária é a única que permite colocar os 5 modelos sob uma régua métrica estritamente comparável.
  2. **Característica dos Datasets:** Tanto o dataset de referência principal (`Dataset_completo.csv`, com **368.017** registros) quanto o recorte complementar (`Dataset_resumido.csv`, com **55.826** registros) possuem apenas o rótulo binário `Label`, não dispondo de categorização multiclasse confiável de ataques.
  3. **Escalabilidade Futura:** Caso surja demanda por classificação multiclasse (ex.: DoS, PortScan, BruteForce), os 4 modelos supervisionados poderão ser treinados em subconjunto rotulado em uma tarefa dedicada, mantendo esta baseline binária como fundação consolidada.

### 2.2 Higiene das Features

Para evitar que os modelos aprendessem atalhos e colapsassem quando implantados em rede real:

1. **Remoção de Identificadores e Timestamps de Captura:**
   - Colunas excluídas: `id`, `srcip`, `sport`, `dstip`, `dsport`, `Stime`, `Ltime`.
   - *Justificativa:* IPs de origem/destino, portas e horários de captura causam forte *overfitting* de laboratório (os algoritmos memorizam os IPs dos nós atacantes sintéticos em vez de aprenderem as dinâmicas de fluxo malicioso).
2. **Remoção de Colunas Constantes, Divergentes ou não Reproduzíveis via Suricata (`eve.json`):**
   - Colunas excluídas: `is_sm_ips_ports` (constante 0 em todas as linhas), `trans_depth`, `res_bdy_len`, `sttl`, `swin`, `stcpb`, `dtcpb`, `synack`, `ackdat`, `ct_state_ttl` e `service`.
   - *Justificativa:* Conforme documentado no `docs/contracts/features_contract_v0.yaml`, campos como `trans_depth` e `res_bdy_len` contêm URLs e métodos HTTP corrompidos (strings no lugar de inteiros); `sttl`, `swin`, `stcpb` e `dtcpb` só existem em blocos parciais de dados de captura de pacote bruta e não estão presentes no log de fluxo padrão do Suricata (`eve.json`); e `service` apresentava 95,2% de valores sentinela nulos/zerados no dataset completo.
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

### 2.3 Divisão Estratificada (Train / Test Split), Isolamento e Considerações sobre Correlação entre Fluxos

- **Particionamento:** 80% para Treinamento (`train_ids10.csv`) e 20% para Teste Final (`test_ids10.csv`) em cada dataset isoladamente.
- **Estratificação:** Executada estritamente via `train_test_split(..., test_size=0.20, stratify=y, random_state=42)`.
- **Tabela de Volumetria e Distribuição de Classes por Dataset:**

| Dataset / Conjunto | Origem | Total de Registros | Benignos (`0`) | Proporção Benignos | Ataques (`1`) | Proporção Ataques |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Completo — Total** | `Dataset_completo.csv` | **368.017** | **31.282** | **8,50%** | **336.735** | **91,50%** |
| **Completo — Treino** | `data/processed/ids10/train_ids10.csv` | **294.413** | **25.026** | **8,50%** | **269.387** | **91,50%** |
| **Completo — Teste** | `data/processed/ids10/test_ids10.csv` | **73.604** | **6.256** | **8,50%** | **67.348** | **91,50%** |
| **Resumido — Total** | `Dataset_resumido.csv` | **55.826** | **26.280** | **47,07%** | **29.546** | **52,93%** |
| **Resumido — Treino** | `data/processed/ids10_resumido/train_ids10.csv` | **44.660** | **21.024** | **47,07%** | **23.636** | **52,93%** |
| **Resumido — Teste** | `data/processed/ids10_resumido/test_ids10.csv` | **11.166** | **5.256** | **47,07%** | **5.910** | **52,93%** |

> **Regra Pétrea de Blindagem do Teste (*Zero Data Leakage*):**
> Os arquivos `test_ids10.csv` (tanto de `ids10/` quanto de `ids10_resumido/`) permaneceram totalmente isolados e intocados durante a exploração, pré-processamento e busca de hiperparâmetros (Etapas 2 e 3), sendo carregados apenas na Etapa 4 para gerar os resultados finais padronizados.

- **Nota Metodológica sobre Divisão Aleatória por Registro e Fluxos Relacionados:**
  - Como o particionamento 80/20 é estratificado **por registro de fluxo** (`random_state = 42`), fluxos originados de uma mesma sessão prolongada, rajada de ataque (ex.: *port scan* ou *flood*) ou janela temporal próxima podem ser sorteados tanto para o conjunto de treinamento quanto para o de teste.
  - Em dados de tráfego de rede, essa proximidade estatística entre fluxos relacionados pode introduzir um **viés otimista** nas métricas (elevando Precisão, Recall, F1 e PR-AUC em comparação a cenários totalmente inéditos no tempo ou em outra topologia de rede).
  - Para evitar memorização direta de *hosts* e janelas de captura, identificadores (`srcip`, `dstip`, `sport`, `dsport`, `Stime`, `Ltime`) foram removidos antes do *split*; contudo, em etapas futuras do projeto, recomenda-se complementar esta baseline com validação agrupada (*GroupKFold* por sessão/janela) ou temporal (*out-of-time*) caso haja metadados de agrupamento consistentes.

- **Artefatos Gerados:**
  - Script: `ml/prepara_dados_ids10.py`
  - Manifestos de auditoria:
    - Dataset Completo: `docs/metrics/ids-10/splits/ids10_split_manifest.json`
    - Dataset Resumido: `docs/metrics/ids-10/splits/ids10_resumido_split_manifest.json`
  - Splits processados (gerados localmente): `data/processed/ids10/{train,test}_ids10.csv` e `data/processed/ids10_resumido/{train,test}_ids10.csv`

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
  - **XGBoost & LightGBM:** `scale_pos_weight = N_neg / N_pos` calculado dinamicamente apenas sobre o treino ($25.026 / 269.387 \approx 0,0929$ no dataset completo; $21.024 / 23.636 \approx 0,8895$ no dataset resumido).
  - **CatBoost:** `auto_class_weights="Balanced"`.

### 3.4 Protocolo Semi-Supervisionado e Definição de Limiar do Isolation Forest (*Novelty Detection*)

- **Princípio Operacional e Treinamento Restrito aos Benignos (`y_train == 0`):** O Isolation Forest constrói árvores binárias aleatórias; instâncias anômalas exigem menos partições para serem isoladas (menor profundidade média). O modelo é ajustado **exclusivamente sobre os registros benignos do treino (`y_train == 0`)** para delimitar a fronteira de normalidade do tráfego legítimo sem depender de assinaturas de ataque.
- **Definição do Limiar de Decisão (`y_pred`):**
  - O limiar discreto de corte é definido internamente pelo `IsolationForest` do Scikit-Learn a partir do hiperparâmetro `contamination` selecionado na validação cruzada (`contamination=0.05` no dataset completo; `contamination='auto'` no dataset resumido), calibrando o `offset_` sobre os escores de normalidade da base de treino (`y_train == 0`).
  - Na inferência, `predict(X_test)` retorna `-1` para fluxos abaixo do limiar (anomalias) e `+1` para fluxos normais, que são mapeados para a formulação binária da tarefa via `y_pred = np.where(raw_pred == -1, 1, 0)` (`1` = ataque, `0` = benigno).
- **Cálculo dos Escores Contínuos (`PR-AUC`) e Demais Métricas:**
  - Como `decision_function(X_test)` retorna valores mais negativos para maior grau de anomalia, o sinal é invertido (`iso_scores = -decision_function(X_test)`) para que ataques (`1`) recebam escores mais elevados ao calcular `average_precision_score(y_test, iso_scores)` (**PR-AUC**).
  - As métricas discretas (**Recall**, **Precisão**, **F1-Score**, **FPR** e matriz de confusão com `labels=[0, 1]`) são calculadas exatamente pela mesma rotina `_calcular_metricas(...)` aplicada aos modelos supervisionados sobre `y_test` e `y_pred`.

- **Artefatos Gerados:**
  - Módulo de Pipelines: `ml/pipeline_ids10.py`

---

## 4. Etapa 3: Busca de Hiperparâmetros — Dataset Completo (`--dataset completo`)

### 4.1 Metodologia de Sintonia Fina

- **Validação Cruzada:** `StratifiedKFold(n_splits=5, shuffle=True, random_state=42)` — garante que cada fold preserve a proporção exata de 8,50% de benignos e 91,50% de ataques do `Dataset_completo.csv`.
- **Métrica Alvo de Otimização:** **PR-AUC (`average_precision`)** — em problemas de NIDS desbalanceados, a ROC-AUC pode ser enganosamente alta devido à dominância de uma das classes. A curva Precision-Recall concentra-se estritamente no compromisso entre Recall (detectar ataques) e Precisão (evitar alertas falsos).
- **Estratégia de Busca:** `RandomizedSearchCV` com $N=8$ iterações por modelo e amostragem estratificada controlada (`60.000` amostras de `train_ids10.csv` do completo) para viabilizar a execução de 5 modelos em 5 folds sem gargalo térmico ou de memória.

### 4.2 Espaços de Busca e Melhores Hiperparâmetros Encontrados (Dataset Completo)

Os resultados da busca obtidos sobre o recorte do `Dataset_completo.csv` foram persistidos em `docs/metrics/ids-10/tuning/ids10_tuning_results.json`:

| Algoritmo | Espaço de Hiperparâmetros Explorados | Melhores Hiperparâmetros Selecionados | PR-AUC CV ($k=5$) | Tempo Tuning (s) |
| :--- | :--- | :--- | :---: | :---: |
| **Random Forest** | `n_estimators`: [100, 150, 200, 300]<br>`max_depth`: [10, 20, None]<br>`min_samples_split`: [2, 5, 10]<br>`max_features`: ['sqrt', 'log2'] | `n_estimators=200`, `max_depth=10`, `min_samples_split=5`, `max_features='log2'` | **0,9968** | 68,09 s |
| **XGBoost** | `n_estimators`: [100, 200, 300, 400]<br>`max_depth`: [4, 6, 8]<br>`learning_rate`: [0.03, 0.1, 0.2]<br>`subsample`: [0.8, 1.0]<br>`colsample_bytree`: [0.8, 1.0] | `n_estimators=200`, `max_depth=8`, `learning_rate=0.03`, `subsample=1.0`, `colsample_bytree=0.8` | **0,9968** | 18,89 s |
| **LightGBM** | `n_estimators`: [100, 200, 300, 400]<br>`num_leaves`: [31, 63, 127]<br>`learning_rate`: [0.03, 0.1, 0.2]<br>`subsample_for_bin`: [20k, 50k, 100k] | `n_estimators=200`, `num_leaves=31`, `learning_rate=0.03`, `subsample_for_bin=50000` | **0,9968** | 39,83 s |
| **CatBoost** | `iterations`: [200, 300, 400, 500]<br>`depth`: [4, 6, 8]<br>`learning_rate`: [0.03, 0.1] | `iterations=200`, `depth=8`, `learning_rate=0.03` | **0,9968** | 396,41 s |
| **Isolation Forest** | `n_estimators`: [100, 150, 200, 300]<br>`max_samples`: ['auto', 256, 512]<br>`contamination`: ['auto', 0.05, 0.085, 0.1] | `n_estimators=300`, `max_samples=512`, `contamination=0.05` | **0,9740** | 49,40 s |

- **Artefatos Gerados:**
  - Script de busca: `ml/busca_hiperparametros_ids10.py`
  - Registro de hiperparâmetros (Completo): `docs/metrics/ids-10/tuning/ids10_tuning_results.json`

---

## 5. Etapa 4: Avaliação Padronizada no Conjunto de Teste — Dataset Completo (`N = 73.604`)

Com os melhores hiperparâmetros selecionados na validação cruzada, os 5 modelos foram treinados e avaliados **no mesmo conjunto de teste final e intocado do Dataset Completo** (`data/processed/ids10/test_ids10.csv`, com **73.604** instâncias).

### 5.1 Tabela Comparativa Consolidada de Métricas (Dataset Completo)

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

### 5.2 Matrizes de Confusão no Teste Final — Dataset Completo ($N = 73.604$)

- **Random Forest:** $TN = 5.791$, $FP = 465$, $FN = 1.301$, $TP = 66.047$
- **XGBoost:** $TN = 5.799$, $FP = 457$, $FN = 1.436$, $TP = 65.912$
- **LightGBM:** $TN = 5.794$, $FP = 462$, $FN = 1.283$, $TP = 66.065$
- **CatBoost:** $TN = 5.802$, $FP = 454$, $FN = 1.660$, $TP = 65.688$
- **Isolation Forest:** $TN = 5.975$, $FP = 281$, $FN = 59.298$, $TP = 8.050$

### 5.3 Evidências Visuais Geradas (Dataset Completo)

Os artefatos gráficos gerados na avaliação consolidam o comportamento de cada estimador no `Dataset_completo.csv`:
1. **Curvas Precision-Recall:** `docs/metrics/ids-10/avaliacao/ids10_precision_recall_curves.png` — demonstra a sobreposição quase perfeita das curvas dos 4 modelos supervisionados no topo direito ($PR\text{-}AUC \approx 0,9965$), e a curva do Isolation Forest sustentando $PR\text{-}AUC = 0,9737$.
2. **Painel de Matrizes de Confusão:** `docs/metrics/ids-10/avaliacao/ids10_confusion_matrices.png` — ilustra a distribuição comparativa dos acertos e erros em cada quadrante.

- **Artefatos da Etapa 4 (Dataset Completo):**
  - Script: `ml/avalia_modelos_ids10.py`
  - Tabela CSV: `docs/metrics/ids-10/avaliacao/ids10_avaliacao_teste.csv`
  - Relatório JSON: `docs/metrics/ids-10/avaliacao/ids10_avaliacao_teste.json`

---

## 6. Etapa 5: Justificativa Técnica do Modelo Candidato

A escolha do modelo candidato para o sistema NIDS do projeto apoia-se na análise integrada das cinco métricas estatísticas exigidas (**Recall**, **Precisão**, **F1-Score**, **PR-AUC** e **FPR**), no contraste entre aprendizagem supervisionada e detecção de anomalias e no custo computacional de inferência:

### 6.1 Pilar 1: Análise Conjunta das Métricas Estatísticas (Recall, Precisão, F1, PR-AUC e FPR)

- **Equilíbrio entre Precisão, PR-AUC e F1-Score:** Os quatro modelos supervisionados apresentam desempenho estatístico praticamente empatado, com **Precisão** de **99,30%–99,31%** e **PR-AUC** de **0,9965–0,9966** no dataset completo (e **Precisão** de **98,80%–98,87%**, **PR-AUC** de **0,9720–0,9722** e **F1-Score** de **0,9594–0,9596** no dataset resumido). Isso indica que todos os quatro classificadores ordenam e separam fluxos maliciosos e benignos com capacidade discriminativa equivalente.
- **Compromisso direto entre Recall e Taxa de Falsos Positivos (FPR):**
  - O **LightGBM** lidera o **Recall** (`0,9809` no completo; `0,9325` no resumido) e o **F1-Score** no completo (`0,9870`), detectando 377 ataques a mais que o CatBoost no teste completo (`66.065` vs. `65.688`), ao custo de gerar mais falsos positivos (`FPR = 7,3849%` no completo e `1,2747%` no resumido).
  - O **CatBoost**, embora fique apenas `0,55` ponto percentual abaixo do LightGBM em Recall no completo (`0,9754` vs. `0,9809`) e apenas `0,02` ponto percentual abaixo no resumido (`0,9323` vs. `0,9325`), entrega **o menor FPR entre todos os supervisionados no dataset completo (`7,2570%`, com 454 falsos positivos)** e mantém **FPR de apenas `1,2367%`** no dataset resumido, preservando **Precisão de `0,9931` / `0,9883`** e **F1-Score de `0,9842` / `0,9595`**.
  - Em operação real de NIDS, reduzir falsos positivos é crítico para evitar a fadiga de alertas (*alert fatigue*) dos analistas de segurança sem abrir mão de alta sensibilidade.

### 6.2 Pilar 2: Trade-off Supervisionado vs. Análise de Anomalias (Isolation Forest)

- **Por que os Supervisionados Dominam o Cenário de Teste:** Os algoritmos supervisionados (*Gradient Boosted Trees* e *Random Forest*) aprenderam com precisão as assinaturas estatísticas dos fluxos de ataque rotulados na base, permitindo separar tráfego malicioso e legítimo com sensibilidade superior a 97,5% no completo e ~93,2% no resumido.
- **O Comportamento do Isolation Forest:**
  - No dataset completo (`91,50%` de ataques), o modelo atingiu **PR-AUC de `0,9737`** no ranking contínuo, mas o corte discreto derivado de `contamination=0.05` produziu **Recall de `0,1195`** (`F1 = 0,2127`), pois o detector assume por construção que anomalias são eventos raros frente à normalidade aprendida em `y_train == 0`.
  - No dataset resumido (`52,93%` de ataques), com `contamination='auto'`, o Isolation Forest subiu para **Recall de `0,9274`**, **Precisão de `0,9633`**, **F1-Score de `0,9450`** e **FPR de `3,9764%`**, mas ainda permanece inferior aos supervisionados em todas as métricas (`F1 = 0,9450` vs. `0,9595`, `PR-AUC = 0,9257` vs. `0,9721` e `FPR` mais de 3x maior).
- **Papel Arquitetural do Isolation Forest:** O Isolation Forest não deve substituir o classificador supervisionado na linha de frente, mas atua como uma **camada complementar (Defesa em Profundidade)** para sinalizar desvios inéditos (*zero-day*) fora das assinaturas conhecidas.

### 6.3 Pilar 3: Custo Computacional, Latência e Throughput de Inferência em Tempo Real

No contexto do PET-IDS, o modelo de Machine Learning receberá eventos de fluxo oriundos do extrator do Suricata e deverá tomar decisões em tempo real ou quase real:

1. **Velocidade de Inferência Incomparável do CatBoost:**
   - O **CatBoost** realizou a inferência das 73.604 conexões de teste do dataset completo em apenas **0,1218 segundos**, correspondendo a uma latência de **1,65 microssegundos por fluxo** ($\approx 0,001655\text{ ms}$), e das 11.166 conexões do resumido em **0,0278 segundos** (**2,49 microssegundos por fluxo** / `0,002486 ms`).
   - No teste completo, isso equivale a um throughput de aproximadamente **604.000 predições por segundo em um único núcleo de CPU**, sendo **3,2x mais rápido que o XGBoost** (`0,3950 s`), **6,4x mais rápido que o Random Forest** (`0,7761 s`), **7,3x mais rápido que o LightGBM** (`0,8939 s`) e **12,3x mais rápido que o Isolation Forest** (`1,4962 s`).
2. **Estrutura de Árvores Simétricas (*Oblivious Trees*):**
   - A superioridade em velocidade decorre das árvores de decisão balanceadas e simétricas do CatBoost, avaliadas via instruções de tabela de consulta (*lookup table*) vetorizadas em CPU, com mínima sobrecarga de memória.
3. **Custo de Treinamento vs. Inferência:**
   - Embora o CatBoost demande mais tempo no treinamento offline (`8,29 s` no completo e `6,42 s` no resumido vs. `< 1 s` de XGBoost/LightGBM), o treinamento é periódico, enquanto a inferência é contínua no pipeline de rede.

### 6.4 Conclusão e Indicação Formal do Modelo Candidato

Considerando conjuntamente todas as métricas estatísticas (**Recall**, **Precisão**, **F1-Score**, **PR-AUC** e **FPR**) e os requisitos operacionais de NIDS:

1. **Modelo Candidato Vencedor para Produção:** **CatBoost**
   - **Justificativa:** Entrega o melhor equilíbrio multidimensional: mantém **Precisão (`0,9931` / `0,9883`)**, **PR-AUC (`0,9965` / `0,9721`)** e **F1-Score (`0,9842` / `0,9595`)** no mesmo patamar do topo, apresenta **o menor FPR entre os supervisionados no dataset completo (`7,2570%`)** e **FPR de apenas `1,2367%`** no resumido, trata variáveis categóricas (`proto` e `state`) nativamente sem explosão dimensional e oferece **latência de inferência 4,6x a 7,3x menor que o LightGBM**.

2. **Modelo Alternativo de Alto Desempenho Estatístico:** **LightGBM**
   - Permanece formalmente registrado como a alternativa principal quando o critério de seleção priorizar exclusivamente a maximização de **Recall (`0,9809` / `0,9325`)** e **F1-Score (`0,9870` / `0,9594`)** com treinamento ultrarrápido (`0,69 s`–`0,89 s`), sendo indicado para processamento assíncrono em lote.

---

## 7. Extensão Comparativa no Dataset Resumido (`--dataset resumido`)

Para validar se um recorte menor e mais balanceado altera o comportamento dos modelos ou justifica trocar o candidato da IDS 10, todo o fluxo (`prepara_dados_ids10.py`, `pipeline_ids10.py`, `busca_hiperparametros_ids10.py` e `avalia_modelos_ids10.py`) foi executado em 100% do `Dataset_resumido.csv` (**55.826** registros: **44.660** de treino e **11.166** de teste, com **52,93%** de ataques e **47,07%** de benignos, `scale_pos_weight = 0,8895`).

### 7.1 Resultados da Busca de Hiperparâmetros (`ids10_resumido_tuning_results.json`)

| Algoritmo | Melhores Hiperparâmetros Selecionados | PR-AUC CV ($k=5$) | Tempo Tuning (s) |
| :--- | :--- | :---: | :---: |
| **Random Forest** | `n_estimators=200`, `max_depth=10`, `min_samples_split=5`, `max_features='log2'` | **0,9725** | 71,40 s |
| **XGBoost** | `n_estimators=200`, `max_depth=8`, `learning_rate=0.03`, `subsample=1.0`, `colsample_bytree=0.8` | **0,9724** | 17,50 s |
| **LightGBM** | `n_estimators=200`, `num_leaves=31`, `learning_rate=0.03`, `subsample_for_bin=50000` | **0,9724** | 30,00 s |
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

- **Artefatos Gerados (Dataset Resumido):**
  - Manifesto e splits: `docs/metrics/ids-10/splits/ids10_resumido_split_manifest.json` e `data/processed/ids10_resumido/`
  - Hiperparâmetros: `docs/metrics/ids-10/tuning/ids10_resumido_tuning_results.json`
  - Avaliação e gráficos: `docs/metrics/ids-10/avaliacao/ids10_resumido_avaliacao_teste.csv`, `docs/metrics/ids-10/avaliacao/ids10_resumido_avaliacao_teste.json`, `docs/metrics/ids-10/avaliacao/ids10_resumido_precision_recall_curves.png` e `docs/metrics/ids-10/avaliacao/ids10_resumido_confusion_matrices.png`

### 7.3 Impacto na Decisão do Modelo: Justifica Mudar?

**Não justifica trocar o modelo candidato.** Os quatro modelos supervisionados permanecem praticamente empatados em desempenho estatístico no teste resumido (F1 entre `0,9594` e `0,9596`, Recall entre `0,9321` e `0,9325`, Precisão entre `0,9880` e `0,9887` e PR-AUC entre `0,9720` e `0,9722`), mantendo a mesma leitura arquitetural da Seção 6:

- **CatBoost segue como principal candidato para inferência em tempo real / baixa latência:** mesmo no lote menor de 11.166 fluxos, o CatBoost foi o mais rápido na inferência (`0,0278 s` / `0,002486 ms/fluxo`, cerca de 2,5x mais rápido que o XGBoost e 4,6x mais rápido que o LightGBM), mantendo FPR baixo (`1,2367%`) e alto F1 (`0,9595`).
- **Queda expressiva do FPR nos supervisionados reforça a leitura sobre desbalanceamento:** com ~47,1% de registros benignos no dataset resumido (contra 8,5% no completo), o FPR dos supervisionados cai de ~7,26%–7,43% para `1,20%–1,27%`, mostrando que o FPR mais alto no dataset completo era fortemente amplificado pela raridade da classe benigna naquele recorte.
- **Ganho do Isolation Forest no recorte balanceado:** no dataset resumido, o Isolation Forest passa de F1 `0,2127` (Recall `0,1195`) para F1 `0,9450` (Recall `0,9274`, Precisão `0,9633`, FPR `3,9764%`), mas ainda fica atrás dos supervisionados em F1 e PR-AUC (`0,9257`) e apresenta a maior latência de inferência (`0,025914 ms/fluxo`), confirmando seu papel como complemento e não substituto principal.
- **LightGBM permanece como alternativa de alto throughput de treino / foco em Recall:** lidera discretamente o Recall no teste resumido (`0,9325`) com treino rápido (`0,69 s`), sendo a opção natural caso a prioridade seja maximizar Recall em pipelines em lote.

---

## 8. Guia de Reprodutibilidade dos Experimentos

Todos os resultados documentados podem ser reproduzidos integralmente (`random_state = 42`) executando os scripts na ordem abaixo a partir da raiz do repositório:

### 8.1 Reprodução no Dataset Completo (`Dataset_completo.csv`)

```bash
python ml/prepara_dados_ids10.py --dataset completo
python ml/pipeline_ids10.py --dataset completo
python ml/busca_hiperparametros_ids10.py --dataset completo --n-jobs 2
python ml/avalia_modelos_ids10.py --dataset completo --n-jobs 2
```

### 8.2 Reprodução no Dataset Resumido (`Dataset_resumido.csv`)

```bash
python ml/prepara_dados_ids10.py --dataset resumido
python ml/pipeline_ids10.py --dataset resumido
python ml/busca_hiperparametros_ids10.py --dataset resumido --full --n-jobs 2
python ml/avalia_modelos_ids10.py --dataset resumido --full --n-jobs 2
```