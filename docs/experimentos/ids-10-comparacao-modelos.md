# Comparação de Modelos para NIDS — Tarefa IDS 10

- **Tarefa:** `IDS 10`
- **Frente:** `Frente ML`
- **Prioridade:** `Must` (MoSCoW)
- **Tamanho:** `G (5 pontos)`
- **Semente Global de Reprodutibilidade:** `random_state = 42`
- **Modelos Avaliados:**
  1. **Random Forest** (Ensemble Bagging)
  2. **XGBoost** (Extreme Gradient Boosting com suporte a histogramas)
  3. **LightGBM** (Light Gradient Boosting Machine com divisão por folhas)
  4. **CatBoost** (Gradient Boosting com tratamento nativo de atributos categóricos)
  5. **Isolation Forest** (Detector de Anomalias Não-Supervisionado / Novelty Detection)

---

## Critérios de Aceitação da Tarefa

> **Critério Formal:**
> Dado o mesmo conjunto de teste, quando os modelos são avaliados, então há tabela com **Recall**, **Precisão**, **F1-Score**, **PR-AUC** e **Taxa de Falsos Positivos (FPR)**, e o modelo candidato é formalmente justificado.

Para atender plenamente ao critério e ao roteiro metodológico estabelecido para a tarefa, a execução é estruturada em 6 etapas:
- **Etapa 1:** Definição do Escopo, Higiene de Features e Divisão Estratificada.
- **Etapa 2:** Pipeline de Pré-processamento Livre de Vazamento (*Data Leakage*).
- **Etapa 3:** Estratégia de Busca de Hiperparâmetros (*Hyperparameter Tuning* com validação cruzada).
- **Etapa 4:** Avaliação Padronizada no Mesmo Conjunto de Teste Final.
- **Etapa 5:** Justificativa Técnica do Modelo Candidato (Desempenho, Trade-off de Detecção e Latência).
- **Etapa 6:** Checklist Final de Entrega da Sprint.

---

## Etapa 1: Definição do Escopo e Preparação do Conjunto de Dados

### 1.1 Formulação do Problema: Classificação Binária

- **Definição de Alvo (`Label`):**
  - `0`: Tráfego Benigno / Legítimo
  - `1`: Tráfego Anômalo / Ataque
- **Justificativa Metodológica:**
  - O **Isolation Forest** é estruturalmente um detector de novidade/anomalia (avalia desvios em relação à normalidade e não discrimina tipos específicos de intrusão).
  - A formulação binária estabelece um **baseline comum imparcial** sob o qual os 5 algoritmos competem sob a mesma métrica de referência e com o mesmo conjunto de teste.
  - Caso haja demanda posterior de classificação detalhada por classe de ataque, uma tabela complementar multiclasse poderá ser derivada para os 4 supervisionados (RF, XGB, LGBM e CatBoost), mantendo a comparação binária como o pilar da IDS 10.

### 1.2 Higiene de Features e Lições de Overfitting de Rede

Com base nas lições aprendidas nas sprints anteriores e nas análises de viabilidade de sensores de rede em produção:

1. **Remoção de Identificadores e Timestamps de Captura:**
   - Colunas removidas: `id`, `srcip`, `sport`, `dstip`, `dsport`, `Stime`, `Ltime`.
   - *Justificativa:* Modelos supervisionados em dados de NIDS memorizam com extrema facilidade IPs específicos, portas e janelas de horário dos geradores de tráfego do laboratório, apresentando métricas enganosamente perfeitas no teste sintético e colapsando completamente quando implantados em redes reais.
2. **Remoção de Colunas Constantes, Divergentes ou com Bug Estrutural:**
   - Colunas excluídas: `is_sm_ips_ports` (constante no dataset), `trans_depth`, `res_bdy_len`, `sttl`, `swin`, `stcpb`, `dtcpb`, `synack`, `ackdat`, `ct_state_ttl` e `service`.
   - *Justificativa:* Estas colunas apresentam discrepâncias semânticas entre os blocos unificados do dataset, bugs de preenchimento ou exigem reassembly de pacotes aprofundado que não pode ser reproduzido confiavelmente em produção a partir de telemetria convencional de sensores como o Suricata (`eve.json`).
3. **Features Selecionadas para Modelagem (11 features consolidadas):**
   - **Numéricas (9 features):**
     - `dur`: Duração total do fluxo (em segundos).
     - `sbytes`: Volume de bytes transmitidos da origem para o destino.
     - `dbytes`: Volume de bytes transmitidos do destino para a origem.
     - `Sload`: Taxa de carga de bits por segundo na origem.
     - `Dload`: Taxa de carga de bits por segundo no destino.
     - `Spkts`: Contagem de pacotes enviados pela origem.
     - `Dpkts`: Contagem de pacotes enviados pelo destino.
     - `smeansz`: Tamanho médio dos pacotes originados.
     - `dmeansz`: Tamanho médio dos pacotes de resposta.
   - **Categóricas (2 features):**
     - `proto`: Protocolo de transporte/rede, normalizado para categorias padronizadas (`TCP`, `UDP`, `ICMP`, `IGMP`, `UNKNOWN`).
     - `state`: Estado da máquina de conexão/fluxo TCP/UDP (com sentinelas vazias tratadas como `UNKNOWN`).

### 1.3 Divisão Estratificada (Train / Test Split) e Regra de Isolamento

- **Particionamento:** 80% para Treino (`train_ids10.csv`) e 20% para Teste Final (`test_ids10.csv`).
- **Estratificação:** Executada estritamente com `train_test_split(..., test_size=0.20, stratify=y, random_state=42)`.
- **Tabela de Volumetria e Distribuição de Classes:**

| Conjunto | Total de Registros | Benignos (`0`) | Proporção (%) | Ataques (`1`) | Proporção (%) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Dataset Completo Lido** | **368.017** | **31.282** | **8,50%** | **336.735** | **91,50%** |
| **Treino (`train_ids10.csv`)** | **294.413** | **25.026** | **8,50%** | **269.387** | **91,50%** |
| **Teste Final (`test_ids10.csv`)** | **73.604** | **6.256** | **8,50%** | **67.348** | **91,50%** |

> **Regra Pétrea de Blindagem do Teste (*Zero Data Leakage*):**
> O arquivo `test_ids10.csv` permanece **completamente intocado** durante todas as etapas de exploração, pré-processamento e busca de hiperparâmetros (Etapas 2 e 3). Ele só é lido na Etapa 4 para extrair o resultado definitivo dos 5 modelos ajustados.

- **Artefatos Gerados na Etapa 1:**
  - Script de particionamento: `scripts/prepara_dados_ids10.py`
  - Manifesto de auditoria: `docs/metrics/ids10_split_manifest.json`
  - Splits em disco: `data/processed/ids10/train_ids10.csv` e `data/processed/ids10/test_ids10.csv`

---

## Etapa 2: Pipeline de Pré-processamento Livre de Vazamento (*Data Leakage*)

### 2.1 Prevenção de Data Leakage via Encapsulamento em `Pipeline`

Se etapas de imputação (média/mediana/moda) ou codificações categóricas fossem aplicadas sobre todo o dataset antes da validação cruzada, o modelo se beneficiaria de informações do conjunto de teste e dos folds de validação (*Data Leakage*), inflando de forma fraudulenta as métricas de performance.

Para evitar qualquer vazamento:
1. Todo o fluxo de transformação é encapsulado em objetos `Pipeline` e `ColumnTransformer` do Scikit-Learn.
2. Cada transformador aprende estatísticas (`fit`) **estritamente nos registros de treino de cada fold** e apenas transforma (`transform`) os dados de validação ou teste.

### 2.2 Estratégias de Imputação e Codificação

- **Imputação de Variáveis Numéricas:**
  - `SimpleImputer(strategy="median")`: Robustez a distribuições assimétricas extremas com caudas pesadas em volumes de bytes e taxas de pacotes.
- **Imputação de Variáveis Categóricas:**
  - `SimpleImputer(strategy="most_frequent")`: Preenchimento por moda categórica a partir do fold de treino.
- **Estratégias de Codificação Especializadas por Algoritmo:**
  - **Random Forest:** `OneHotEncoder(handle_unknown="ignore", sparse_output=False)` para expandir ortogonalmente as categorias `proto` e `state`.
  - **XGBoost e LightGBM:** `OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)` — reduz o consumo de memória RAM e preserva a capacidade nativa de partições ótimas em árvores de boosting sem a inflação de dimensionalidade gerada pelo One-Hot.
  - **CatBoost:** Utilização nativa do parâmetro `cat_features=['proto', 'state']` após imputação de strings, acionando o algoritmo de estatísticas de alvo ordenadas (*Ordered Target Statistics*) do CatBoost, que reduz o sobreajuste e elimina a necessidade de codificação manual.
  - **Isolation Forest:** Pipeline com `OneHotEncoder` integrado, transformando os dados em representação contínua para particionamento recursivo das árvores de isolamento.

### 2.3 Tratamento de Desbalanceamento sem SMOTE Prévio

- **O Risco do SMOTE em NIDS:** Aplicar SMOTE em dados de rede gera tráfego sintético artificial no espaço vetorial contínuo que não corresponde a regras reais do protocolo TCP/IP e, se executado antes da validação cruzada, vaza conexões sintéticas entre treino e teste.
- **Solução com Pesos Nativos de Classes:**
  - **Random Forest:** `class_weight="balanced"` — ajusta as penalidades de impureza de Gini de forma inversamente proporcional à frequência das classes.
  - **XGBoost e LightGBM:** Parâmetro `scale_pos_weight = N_neg / N_pos` calculado dinamicamente no subconjunto de treino de cada fold ($25.026 / 269.387 \approx 0,0929$), compensando a proporção de 91,5% de ataques.
  - **CatBoost:** `auto_class_weights="Balanced"`.

### 2.4 Protocolo Semi-Supervisionado para o Isolation Forest (*Novelty Detection*)

- **Princípio Operacional:** O Isolation Forest isola instâncias construindo árvores binárias aleatórias. Pontos anômalos necessitam de menos partições para serem isolados na árvore.
- **Treino Exclusivo com Tráfego Benigno (`Label == 0`):**
  - O modelo é ajustado estritamente sobre as instâncias normais do treino.
  - Esse procedimento estabelece a fronteira do tráfego legítimo, garantindo que o detector atue como detector de novidades (sem sofrer contaminação pelas assinaturas de ataques conhecidos).
- **Mapeamento de Scores para PR-AUC:**
  - A função `decision_function(X)` do Isolation Forest retorna valores menores (mais negativos) para fluxos anômalos.
  - O score de anomalia é invertido (`score = -model.decision_function(X)`), permitindo que fluxos suspeitos tenham maiores scores e possibilitando o cálculo correto da métrica `average_precision_score(y_true, score)` para a classe positiva (`1 = ataque`).

- **Artefatos da Etapa 2:**
  - Módulo de Pipelines: `/scripts/pipeline_ids10.py`

---

## Etapa 3: Busca de Hiperparâmetros (*Hyperparameter Tuning*)

### 3.1 Estratégia de Validação e Métrica de Otimização

A busca de hiperparâmetros para os 5 algoritmos é executada sobre o subconjunto de treino (`train_ids10.csv`), adotando uma metodologia que assegura reprodutibilidade, tratamento do desbalanceamento e foco na eficácia de detecção de intrusões:

1. **Validação Cruzada Estratificada (`StratifiedKFold`, $k=5$):**
   - Garante que cada um dos 5 *folds* de validação mantenha exatamente a mesma proporção de classes do treino (8,50% de tráfego benigno e 91,50% de ataques), prevenindo partições com sub-representação da classe minoritária.
   - O embaralhamento com semente fixa (`shuffle=True`, `random_state=42`) assegura a comparabilidade direta das avaliações entre todos os modelos.
2. **Métrica de Avaliação: PR-AUC (`average_precision`):**
   - Em problemas de NIDS desbalanceados, métricas convencionais como acurácia ou até mesmo ROC-AUC podem produzir uma falsa impressão de alto desempenho devido à predominância de uma das classes.
   - A área sob a curva Precision-Recall (PR-AUC) foca diretamente no compromisso entre **detectar ataques reais (Recall)** e **manter os alertas confiáveis (Precisão)**, avaliando a qualidade do ranqueamento das probabilidades atribuídas a cada fluxo.
3. **Busca Aleatória Amostrada (*Randomized Search*):**
   - Dada a dimensão dos espaços de hiperparâmetros e o volume do conjunto de dados, uma busca em grade exaustiva (*GridSearchCV*) apresentaria um custo computacional desproporcional. A amostragem aleatória de combinações permite explorar eficientemente distribuições contínuas e discretas, encontrando configurações de alto desempenho em um número controlado de iterações (`n_iter`).

### 3.2 Arquitetura e Implementação do Código (`scripts/busca_hiperparametros_ids10.py`)

O script `scripts/busca_hiperparametros_ids10.py` centraliza o processo de sintonia fina através de funções modulares projetadas para cada paradigma de aprendizado:

1. **Função `_tunear_estimador_sklearn`:**
   - Empregada para **Random Forest**, **XGBoost** e **LightGBM**, integrando o `RandomizedSearchCV` do Scikit-Learn com os pipelines definidos em `scripts/pipeline_ids10.py`.
   - O pré-processamento (imputação e codificação) é recalculado internamente dentro de cada fold do `cv`, assegurando isolamento contra vazamento de dados.
   - O paralelismo é configurado de forma controlada (`n_jobs`), mantendo os estimadores internos em execução unithread para evitar contenção de recursos.
2. **Função `_tunear_catboost`:**
   - Implementa uma busca aleatória customizada para o **CatBoost**, que requer um tratamento especializado de atributos categóricos.
   - Em cada fold da validação cruzada, a função `preparar_dados_catboost` ajusta os imputadores no fold de treino e transforma o fold de validação, repassando os atributos categóricos (`proto` e `state`) diretamente ao estimador com `cat_features`.
   - As probabilidades preditas no fold de validação são avaliadas com `average_precision_score(y_va, probs)`, calculando a média dos scores dos folds para selecionar a melhor combinação.
3. **Função `_tunear_isolation_forest`:**
   - Implementa a busca para o **Isolation Forest** sob o paradigma **semi-supervisionado (*Novelty Detection*)**.
   - Em cada iteração da validação cruzada, o pipeline é ajustado **estritamente sobre as instâncias benignas (`y == 0`)** do fold de treino, aprendendo o perfil estatístico de tráfego normal.
   - Para avaliar a capacidade de detecção de ataques no fold de validação, o sinal de `decision_function` é invertido (`score = -pipe.decision_function(X_va)`), de modo que fluxos anômalos recebam pontuações mais altas. O PR-AUC é então calculado contra os rótulos reais (`1 = ataque`).
4. **Função `_amostrar_treino`:**
   - Permite a aplicação de uma subamostragem estratificada controlada via `StratifiedShuffleSplit` sobre os dados de treino para a fase de exploração de hiperparâmetros, mantendo a proporção exata das classes e possibilitando flexibilidade na escala do experimento.
5. **Função `_salvar_checkpoint` e Execução Modular:**
   - Implementa persistência incremental: os melhores parâmetros e métricas são salvos em formato JSON `docs/metrics/ids10_tuning_results.json` imediatamente após a conclusão de cada modelo.
   - A interface de linha de comando (`argparse`) suporta a seleção individual ou conjunta de algoritmos (`--models rf xgb lgbm cb if`), configuração de folds (`--n-splits`), iterações (`--n-iter`) e controle de concorrência (`--n-jobs`).

### 3.3 Espaços de Hiperparâmetros Configurados e Justificativas Técnicas

Os espaços de busca foram definidos para contemplar os principais parâmetros de capacidade, regularização e amostragem de cada arquitetura:

- **Random Forest:**
  - `classifier__n_estimators` `[100, 150, 200, 300]`: Controla a quantidade de árvores na floresta para convergência do erro de generalização por agregação (*bagging*).
  - `classifier__max_depth` `[10, 20, None]`: Avalia diferentes níveis de profundidade, limitando a complexidade individual das árvores para controlar o sobreajuste.
  - `classifier__min_samples_split` `[2, 5, 10]`: Define o número mínimo de observações necessárias para dividir um nó interno, atuando como regularizador de granularidade.
  - `classifier__max_features` `["sqrt", "log2"]`: Número de variáveis sorteadas aleatoriamente em cada divisão para reduzir a correlação entre as árvores.
- **XGBoost:**
  - `classifier__n_estimators` `[100, 200, 300, 400]`: Quantidade de etapas de boosting adicionadas ao comitê.
  - `classifier__max_depth` `[4, 6, 8]`: Profundidade máxima de cada árvore de decisão fraca.
  - `classifier__learning_rate` `[0.03, 0.1, 0.2]`: Taxa de amortecimento (*shrinkage*) dos pesos atribuídos a cada nova árvore.
  - `classifier__subsample` `[0.8, 1.0]`: Fração de instâncias sorteadas para o treinamento de cada árvore (regularização estocástica).
  - `classifier__colsample_bytree` `[0.8, 1.0]`: Fração de atributos amostrados para a construção de cada árvore.
  - `tree_method="hist"`: Utilização do particionamento por histogramas contínuos, acelerando a identificação dos pontos de corte.
- **LightGBM:**
  - `classifier__n_estimators` `[100, 200, 300, 400]`: Número de iterações de boosting.
  - `classifier__num_leaves` `[31, 63, 127]`: Parâmetro primário que dita a complexidade do modelo baseado em crescimento orientado por folhas (*leaf-wise*).
  - `classifier__learning_rate` `[0.03, 0.1, 0.2]`: Taxa de aprendizado.
  - `classifier__subsample_for_bin` `[20000, 50000, 100000]`: Volume de registros amostrados para calibrar os limites dos bins categóricos e contínuos.
- **CatBoost:**
  - `iterations` `[200, 300, 400, 500]`: Número de iterações do processo de boosting simétrico (*oblivious trees*).
  - `depth` `[4, 6, 8]`: Profundidade das árvores balanceadas.
  - `learning_rate` `[0.03, 0.1]`: Taxa de aprendizado.
  - `cat_features=['proto', 'state']`: Mapeamento nativo que aciona o cálculo de estatísticas de alvo com ordenação temporal artificial para evitar vazamento interno de rótulos.
- **Isolation Forest:**
  - `n_estimators` `[100, 150, 200, 300]`: Número de árvores aleatórias de isolamento para estabilização da estimativa de comprimento médio de caminho (*path length*).
  - `max_samples` `["auto", 256, 512]`: Quantidade de amostras sorteadas para construir cada árvore; amostragens menores reduzem o mascaramento (*masking* e *swamping*) de anomalias em aglomerados densos.
  - `contamination` `["auto", 0.05, 0.085, 0.1]`: Proporção esperada de anomalias nos dados, utilizada para determinar o limiar de decisão da fronteira normal.

### 3.4 Execução da Busca

A busca pode ser disparada através da linha de comando, permitindo flexibilidade de acordo com os recursos e modelos desejados:

```bash
# Execução padrão com validação cruzada de 5 folds para os 5 algoritmos:
python scripts/busca_hiperparametros_ids10.py --n-splits 5 --n-iter 8

# Execução direcionada a modelos específicos (exemplo: Random Forest e XGBoost):
python scripts/busca_hiperparametros_ids10.py --models rf xgb --n-splits 5 --n-iter 8

# Execução utilizando todo o volume de treino disponível:
python scripts/busca_hiperparametros_ids10.py --full --n-splits 5 --n-iter 8
```

- **Artefatos da Etapa 3:**
  - Script de busca: `scripts/busca_hiperparametros_ids10.py`
  - Registro de hiperparâmetros selecionados: `docs/metrics/ids10_tuning_results.json`

---
