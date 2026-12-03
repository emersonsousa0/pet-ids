# Rastreamento de experimentos e versionamento de modelos com MLflow

## 1. Objetivo

Esta documentação apresenta a implementação do MLflow no projeto PET-IDS, referente à tarefa IDS 11.

O objetivo é integrar o rastreamento de experimentos e o versionamento de modelos ao processo de treinamento do baseline Random Forest, permitindo registrar e consultar:

- Hiperparâmetros utilizados no treinamento.
- Métricas de avaliação do modelo.
- Hash SHA-256 do dataset.
- Lista de features utilizadas.
- Artefatos produzidos durante o treinamento.
- Execuções e versões do modelo no MLflow Model Registry.

A implementação utiliza como referência o Pipeline de classificação desenvolvido anteriormente na tarefa IDS 8.

## 2. Ferramentas utilizadas

As ferramentas e bibliotecas utilizadas foram:

| Ferramenta | Utilização |
|---|---|
| Python 3.12.10 | Linguagem de programação |
| MLflow 3.18.0 | Rastreamento de experimentos e versionamento de modelos |
| Scikit-learn 1.9.1 | Pipeline, pré-processamento e classificação |
| Pandas 3.1.1 | Manipulação dos dados |
| NumPy 2.5.4 | Operações numéricas |
| Joblib 1.6.0 | Persistência local do modelo |
| SQLite | Armazenamento local dos dados de rastreamento do MLflow |

As dependências do projeto estão especificadas no arquivo `requirements.txt`.

## 3. Configuração do experimento

Foi configurado um experimento no MLflow com o nome:

`PET-IDS-RandomForest`

O armazenamento de rastreamento utiliza um banco SQLite local, enquanto os artefatos são armazenados no diretório local configurado para o MLflow.

O modelo registrado utiliza o nome:

`PET-IDS-RandomForest`

O treinamento é executado pelo script:

`scripts/treina_random_forest.py`

O script mantém a estrutura do baseline desenvolvido na IDS 8, incluindo o pré-processamento, a divisão dos dados e o treinamento do Random Forest.

A configuração do modelo utiliza:

| Parâmetro | Valor |
|---|---|
| Algoritmo | RandomForestClassifier |
| `n_estimators` | 200 |
| `class_weight` | balanced |
| `random_state` | 42 |
| `n_jobs` | -1 |
| `test_size` | 0.20 |

A divisão dos dados utiliza estratificação para preservar a proporção das classes nos conjuntos de treinamento e teste.

## 4. Informações registradas

Durante cada execução concluída, o MLflow registra os parâmetros, as métricas e os artefatos associados ao treinamento.

### 4.1 Hiperparâmetros

Os seguintes parâmetros do Random Forest são registrados:

| Parâmetro | Valor |
|---|---|
| `n_estimators` | 200 |
| `class_weight` | balanced |
| `random_state` | 42 |
| `n_jobs` | -1 |

Também são registradas informações relacionadas ao conjunto de dados e ao treinamento, incluindo:

- Quantidade total de registros selecionados.
- Quantidade de registros de treinamento.
- Quantidade de registros de teste.
- Hash SHA-256 do dataset.
- Identificação do dataset utilizado.

### 4.2 Métricas

O experimento registra métricas gerais e métricas por classe.

As métricas utilizadas são:

- Acurácia.
- Precisão.
- Recall.
- F1-score.
- PR-AUC (Average Precision).
- Matriz de confusão.

As métricas por classe permitem avaliar separadamente o desempenho na identificação de tráfego benigno e de ataques.

### 4.3 Hash do dataset

Para garantir a identificação do arquivo utilizado no treinamento, o script calcula o hash SHA-256 do dataset.

Arquivo utilizado:

`Dataset_resumido.csv`

Hash SHA-256:

`bd775a4e982055794c8feda3d4cfcb7ddcea1c4d4e4c4048f0cfcaf8bcd23445`

O hash permite verificar se o arquivo utilizado em diferentes execuções corresponde ao mesmo conteúdo.

### 4.4 Lista de features

O experimento registra a lista de features utilizadas pelo Pipeline.

As features numéricas são:

- `dur`
- `sbytes`
- `dbytes`
- `Sload`
- `Dload`
- `Spkts`
- `Dpkts`
- `smeansz`
- `dmeansz`

As features categóricas são:

- `proto`
- `state`

A variável de destino é:

`Label`

A codificação das classes utilizada é:

| Valor | Significado |
|---|---|
| 0 | Tráfego benigno |
| 1 | Ataque |

O pré-processamento utiliza imputação pela mediana nas features numéricas e imputação pela categoria mais frequente, seguida de One-Hot Encoding, nas features categóricas.

A coluna `service` não foi utilizada no baseline.

## 5. Artefatos registrados

Além dos parâmetros e das métricas, o MLflow armazena artefatos relacionados ao experimento.

Os principais caminhos registrados são:

| Caminho | Descrição |
|---|---|
| `metadata/dataset.json` | Informações do dataset |
| `metadata/features.json` | Lista de features utilizadas |
| `metrics/matriz_confusao.json` | Matriz de confusão |
| `metrics/random_forest_baseline.json` | Métricas e informações do baseline |
| `models/joblib/random_forest_baseline.joblib` | Pipeline treinado em formato Joblib |

Além dos artefatos registrados no MLflow, o script preserva os arquivos locais:

- `models/random_forest_baseline.joblib`
- `docs/metrics/random_forest_baseline.json`

## 6. Registro e versionamento do modelo

O Pipeline treinado é registrado no MLflow Model Registry com o nome:

`PET-IDS-RandomForest`

Durante as execuções realizadas, foram registradas três versões do modelo:

| Informação | Versão 1 | Versão 2 | Versão 3 |
|---|---|---|---|
| Status | READY | READY | READY |
| Identificação da execução | `6c52f6adac2c40fb953842a2dbbdac29` | `aa9d85ac936f420e875a049684a5e54f` | `9f067e61a48944649087d3bb370bd227` |
| Resultado | Registro e validação do carregamento | Registro concluído | Registro concluído |

A versão 3 é a versão mais recente no Model Registry.

As três versões foram produzidas com os mesmos parâmetros, dataset e configuração de treinamento, apresentando os mesmos resultados. Portanto, a criação das versões 2 e 3 representa novas execuções e novos registros, não melhorias de desempenho em relação à versão 1.

O modelo foi identificado com as tags:

- `model_role=baseline`
- `model_status=baseline_pending_approval`

Essas identificações indicam que o modelo é uma referência inicial e ainda está pendente de aprovação.

As versões registradas não devem ser consideradas automaticamente o melhor modelo definitivo, pois ainda não foi realizada uma comparação entre diferentes algoritmos e configurações.

## 7. Resultados das execuções

As três execuções concluídas mantiveram os mesmos resultados do baseline original da tarefa IDS 8. Isso ocorreu porque foram utilizados o mesmo dataset, os mesmos parâmetros e a mesma configuração de treinamento.

### 7.1 Métricas gerais

- Acurácia geral: **98,36%**
- Registros selecionados: **32.672**
- Registros de treinamento: **26.137**
- Registros de teste: **6.535**
- Divisão dos dados: 80% para treinamento e 20% para teste.
- `random_state=42`

### 7.2 Métricas por classe

| Métrica | Classe 0 (Benigno) | Classe 1 (Ataque) |
|---|---:|---:|
| Precisão | 0,9299 | 0,9959 |
| Recall | 0,9809 | 0,9842 |
| F1-score | 0,9547 | 0,9900 |
| PR-AUC | 0,9922 | 0,9993 |
| Suporte | 1.149 | 5.386 |

### 7.3 Matriz de confusão

| | Predito benigno | Predito ataque |
|---|---:|---:|
| Real benigno | 1.127 | 22 |
| Real ataque | 85 | 5.301 |

Os resultados indicam que o baseline apresentou bom desempenho na identificação das duas classes. Entretanto, esses valores representam uma avaliação inicial e não comprovam superioridade em relação a outros algoritmos.

## 8. Validação do registro e carregamento

O registro do modelo foi verificado por meio do MLflow Model Registry.

Foram confirmadas três versões com status `READY`:

- Versão 1: registrada e validada por meio do carregamento.
- Versão 2: registro concluído.
- Versão 3: registro concluído e versão mais recente.

O carregamento da versão 1 foi testado utilizando `mlflow.sklearn.load_model`, com o identificador:

`models:/PET-IDS-RandomForest/1`

Após o carregamento, o modelo foi utilizado para realizar previsões sobre cinco registros, produzindo o resultado:

`[0 0 0 0 1]`

Essa validação demonstrou que o Pipeline registrado pode ser recuperado do Model Registry e utilizado para inferência.

As versões 2 e 3 tiveram seu registro e status confirmados, mas não foram submetidas a um teste independente de carregamento nesta etapa.

## 9. Como reproduzir o experimento

Com o ambiente virtual ativado e o dataset disponível na raiz do projeto, os seguintes comandos permitem reproduzir o treinamento.

Instalação das dependências:

```powershell
python -m pip install -r requirements.txt
```

Execução do treinamento e registro no MLflow:

```powershell
python .\scripts\treina_random_forest.py
```

A execução realiza o treinamento, calcula as métricas, registra os parâmetros e artefatos e cria uma nova versão do modelo no Model Registry.

**Atenção:** cada nova execução bem-sucedida pode gerar outra versão do modelo. Portanto, não é necessário executar novamente o treinamento apenas para consultar os resultados já registrados.

Para abrir a interface de acompanhamento do MLflow:

```powershell
mlflow ui --backend-store-uri sqlite:///mlflow.db
```

Depois, acessar no navegador:

`http://127.0.0.1:5000`

A interface permite consultar os experimentos, execuções, parâmetros, métricas e modelos registrados.

## 10. Organização e rastreabilidade

O experimento mantém informações suficientes para identificar a configuração utilizada e relacionar os resultados ao dataset e ao modelo produzido.

Entre os dados registrados estão:

- Hiperparâmetros do Random Forest.
- Métricas gerais e métricas por classe.
- Hash SHA-256 do dataset.
- Quantidade de registros utilizados.
- Lista de features.
- Artefatos do treinamento.
- Identificação das execuções e versões do modelo.

O hash SHA-256 utilizado para identificar o arquivo `Dataset_resumido.csv` foi:

`bd775a4e982055794c8feda3d4cfcb7ddcea1c4d4e4c4048f0cfcaf8bcd23445`

Os arquivos locais de acompanhamento do experimento e os artefatos registrados no MLflow complementam a rastreabilidade do processo.

## 11. Conclusão

A implementação do MLflow no projeto PET-IDS permitiu integrar o rastreamento de experimentos e o versionamento do modelo ao processo de treinamento do baseline Random Forest.

Foram registrados os hiperparâmetros, as métricas, o hash do dataset, a lista de features e os artefatos produzidos. Também foi realizado o registro do Pipeline no Model Registry, com três versões identificadas e com status `READY`.

O carregamento da primeira versão foi validado e utilizado para realizar previsões, demonstrando a possibilidade de recuperar o modelo registrado para utilização posterior.

Dessa forma, a implementação atende aos objetivos de rastreabilidade e versionamento estabelecidos para a tarefa IDS 11.

O modelo permanece classificado como baseline pendente de aprovação. Uma comparação com outros algoritmos e configurações poderá ser realizada em etapas futuras para avaliar se existe uma alternativa com desempenho superior.