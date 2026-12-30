# PET IDS — Detecção Inteligente de Ameaças

## Sobre o projeto

Este repositório reúne o desenvolvimento de um projeto de detecção inteligente de ameaças, realizado no âmbito do Programa de Educação Tutorial (PET).

A proposta é estudar e desenvolver soluções voltadas à identificação de possíveis ameaças, utilizando técnicas de análise de dados e inteligência artificial.

## Objetivos

- Investigar métodos de detecção inteligente de ameaças.
- Organizar os experimentos e o desenvolvimento do projeto.
- Desenvolver e avaliar soluções de detecção.
- Promover a colaboração e o versionamento do código.

## Organização do repositório

O projeto utiliza Git e GitHub para controle de versão e colaboração entre os integrantes.

As contribuições devem seguir as orientações descritas no arquivo `CONTRIBUTING.md`.

## Estrutura do repositório

```
.github/workflows/   CI (GitHub Actions)
docs/                contratos, ADRs, diagramas e relatórios
lab/                 laboratório isolado (scripts de ataque e coleta)
ml/                  código de Machine Learning
services/            serviços do pipeline
  capture/           captura de tráfego -> Redis Streams
  suricata/          Suricata em container (regras ET Open)
  inference/         serviço de inferência
  alerts/            serviço de alertas
  postgres/          banco e migrações
  grafana/           dashboards
  prometheus/        métricas
  vps/               reservado (VPS adiada)
scripts/             scripts de treinamento, experimentação e inspeção do dataset
data/                dados locais (fora do Git; só o README é versionado)
models/              modelos treinados, apenas local (fora do Git)
```

Cada pasta tem um README curto com seu propósito. Dados pesados e PCAPs nunca são versionados.

Principais diretórios e arquivos de documentação:

| Caminho | Descrição |
|---|---|
| `scripts/` | Scripts de treinamento e experimentação. |
| `docs/contracts/` | Contratos e definições das variáveis utilizadas. |
| `docs/decisions/` | Registros de decisões técnicas. |
| `docs/experimentos/` | Relatórios dos experimentos realizados. |
| `docs/metrics/` | Resultados e métricas dos modelos. |
| `models/` | Armazenamento local dos modelos treinados. |
| `requirements.txt` | Dependências Python do projeto. |
| `CONTRIBUTING.md` | Orientações para contribuição. |

## Tecnologias

- Python
- Pandas
- NumPy
- Scikit-learn
- Joblib
- Git e GitHub

## Experimento: Baseline de Random Forest

O projeto possui um experimento inicial de classificação utilizando Random Forest para identificar fluxos de rede benignos e fluxos associados a ataques.

O modelo utiliza um `Pipeline` do Scikit-learn, integrando o pré-processamento dos dados e o treinamento do classificador.

### Dataset

O experimento utiliza o arquivo `Dataset_resumido.csv`, considerando somente os registros que possuem duração (`dur`) preenchida.

A variável `Label` representa as classes:

- `0`: tráfego benigno.
- `1`: tráfego de ataque.

O conjunto utilizado contém 32.672 registros, divididos em:

- 26.137 registros para treinamento.
- 6.535 registros para teste.

O dataset deve estar disponível na raiz do projeto e não é versionado no GitHub.

### Pré-processamento

O Pipeline realiza:

- Preenchimento de valores ausentes nas variáveis numéricas pela mediana.
- Preenchimento de valores ausentes nas variáveis categóricas pelo valor mais frequente.
- Codificação das variáveis categóricas com `OneHotEncoder`.
- Treinamento do classificador `RandomForestClassifier`.

A configuração principal utiliza 200 árvores, `class_weight="balanced"` e `random_state=42`.

### Como executar

Crie um ambiente virtual Python:

```powershell
python -m venv .venv
```

Ative o ambiente no Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Instale as dependências:

```powershell
python -m pip install -r requirements.txt
```

Disponibilize o arquivo `Dataset_resumido.csv` na raiz do projeto e execute:

```powershell
python .\scripts\treina_random_forest.py
```

Ao final, o script gera o modelo treinado e o arquivo com as métricas.

### Resultados

Resultados obtidos no conjunto de teste:

| Métrica | Resultado |
|---|---:|
| Acurácia | 98,36% |
| Precision — benigno | 92,99% |
| Recall — benigno | 98,09% |
| F1-score — benigno | 95,47% |
| PR-AUC — benigno | 99,22% |
| Precision — ataque | 99,59% |
| Recall — ataque | 98,42% |
| F1-score — ataque | 99,00% |
| PR-AUC — ataque | 99,93% |
| Falsos positivos | 22 |
| Falsos negativos | 85 |

Os resultados completos, incluindo a matriz de confusão, estão disponíveis em:

- `docs/metrics/random_forest_baseline.json`
- `docs/experimentos/baseline-random-forest.md`

### Artefatos gerados

O treinamento produz:

- `models/random_forest_baseline.joblib`: Pipeline treinado, salvo localmente para reutilização.
- `docs/metrics/random_forest_baseline.json`: métricas, parâmetros e matriz de confusão.

O diretório `models/` está incluído no `.gitignore`, portanto o modelo binário não é enviado automaticamente ao GitHub.

**Observação:** os resultados representam um baseline experimental. A avaliação utiliza uma divisão aleatória do mesmo conjunto de dados e ainda precisa ser complementada com testes em dados independentes antes de qualquer aplicação em ambiente real.

## Ambiente de desenvolvimento

Pré-requisitos:

- **Git**
- **Docker** (ou **Docker Desktop** no Windows) com **Compose v2** recente
- **`make`** (Linux, macOS, WSL2 ou Git Bash com `make`) — opcional, há comandos diretos abaixo para quem não tem `make`.

> **Windows — erro `WSL not installed` no Docker Desktop:**
> Se ao abrir o Docker Desktop aparecer o aviso **"Windows Subsystem for Linux (WSL) is not installed"**, abra o **PowerShell como Administrador** e execute:
> ```powershell
> wsl --install
> ```
> Aguarde o download e a instalação concluírem, **reinicie o computador** e abra o Docker Desktop novamente até o status ficar *Engine running*.
>
> **Nota (erro `Wsl/UpdatePackage/HTTP_E_STATUS_FORBIDDEN` / `Proibido (403)`):**
> Se aparecer esse erro ao final da instalação do WSL, mas com a mensagem **`A operação foi concluída com êxito`**, pode ignorá-lo: o WSL já foi instalado e apenas a checagem automática de atualização foi bloqueada/limitada. Basta pressionar qualquer tecla para fechar a janela e reiniciar o computador. Caso queira atualizar depois, execute no PowerShell como Administrador:
> ```powershell
> wsl --update --web-download
> ```

---

1. Clonar o repositório
```Bash
git clone https://github.com/emersonsousa0/pet-ids.git
```
Em seguida acesse a pasta do projeto via Git Bash
```Bash
cd pet-ids
```
Exemplo:
```Bash
cd Documents/pet-ids
```
2. Subir o sistema

Com make (Linux, macOS, WSL2 ou Git Bash com make):
```Bash
make up
```

Sem make (Windows PowerShell ou Git Bash):
```Bash
git config core.hooksPath .githooks
docker compose up -d --wait
```
Nota (Git Bash no Windows): prefixe comandos com MSYS_NO_PATHCONV=1 ao passar caminhos POSIX de contêiner (ex.: PCAP_PATH=/captures/arquivo.pcap).

3. Verificar se está tudo saudável
```Bash
docker compose ps
docker compose exec redis redis-cli ping
```
Para conferir, `docker compose ps` deve mostrar (Redis, Postgres, ids-sensor, grafana, capture e inference ) como `healthy` e o Redis responde PONG.

4. Comandos úteis do dia a dia e variáveis locais

| Ação | Com `make` | Sem `make` (`docker compose`) |
| :--- | :--- | :--- |
| Subir a stack | `make up` | `docker compose up -d --wait` |
| Parar os contêineres | `make down` | `docker compose down` |
| Parar e apagar volumes/dados locais | `make reset` | `docker compose down -v` |
| Acompanhar logs | `make logs` | `docker compose logs -f` |
| Rodar lint (Ruff) | `make lint` | `docker compose run --rm -T tools check .` |

Os valores padrão (usuário, senha e portas) ficam no `docker-compose.yml`. Para alterá-los, copie `.env.example` para `.env`.

Hook de pre-commit:

O hook executa o Ruff dentro de um contêiner e exige o Docker em execução. Para corrigir apontamentos automaticamente:
```Bash
docker compose run --rm tools check --fix .
docker compose run --rm tools format .
``` 
5. Serviços de captura e análise sob demanda

### Captura para Redis Streams (IDS 16)

Suporta os modos CAPTURE_MODE=pcap e CAPTURE_MODE=live, publicando eventos no stream ids:flows. Detalhes completos em services/capture/README.md.

```Bash
# Modo replay de PCAP (no Git Bash/Windows, use MSYS_NO_PATHCONV=1)
MSYS_NO_PATHCONV=1 PCAP_PATH=/captures/teste_ids16.pcap docker compose run --rm capture

# Modo captura ao vivo
MSYS_NO_PATHCONV=1 CAPTURE_MODE=live IFACE=eth0 docker compose up -d capture

# Verificar registros publicados no stream
docker compose exec redis redis-cli XLEN ids:flows
docker compose exec redis redis-cli XREVRANGE ids:flows + - COUNT 5
```

### Suricata com regras ET Open (IDS 14)

O Suricata 8.0.3 roda em contêiner sob demanda (perfil `suricata`, fora do `make up`), lê um PCAP de `data/pcap/` e grava `eve.json`, alertas e o relatório de cobertura do ranking 80/20 em `data/suricata/<nome-do-pcap>/`.

```bash
make suricata-regras                        # instala o ET Open e grava a versão usada
make suricata-pcap PCAP=meu_arquivo.pcap    # processa data/pcap/meu_arquivo.pcap
make suricata-demo                          # gera um PCAP sintético e processa
```

Detalhes e comandos para PowerShell em `services/suricata/README.md`. Resultado da primeira execução em `docs/experimentos/ids-14-suricata-cobertura.md`.

## Contribuição

As alterações devem ser realizadas em branches separadas e submetidas por Pull Requests, seguindo as regras de revisão e aprovação configuradas no repositório.

As orientações para contribuir estão disponíveis em `CONTRIBUTING.md`.

##Segurança e GitHub Secrets

O projeto utiliza GitHub Actions para executar verificações de código e testes automatizados.

GitHub Secrets

Atualmente, os workflows de CI não necessitam de credenciais externas. Portanto, nenhum GitHub Secret precisa ser cadastrado.

As credenciais utilizadas nos testes do PostgreSQL são fictícias e servem exclusivamente para o ambiente temporário de testes.

Quando houver necessidade de utilizar credenciais reais, elas deverão ser cadastradas em:

"Settings → Secrets and variables → Actions"

Nos workflows, deverão ser acessadas por meio de "${{ secrets.NOME_DO_SECRET }}".

Responsabilidades

A criação e manutenção dos Secrets são responsabilidades dos usuários com permissão administrativa no repositório.

Informações não sensíveis, como portas e nomes de banco de dados, devem ser configuradas como Variables.

Proteções de segurança

As proteções de segurança previstas para o repositório são:

- Secret scanning.
- Push protection.

Limitações

- Secrets não são disponibilizados para workflows de Pull Requests provenientes de forks.
- Somente usuários com permissão administrativa podem criar ou editar Secrets.

Nenhuma senha ou token real deve ser armazenado diretamente no código, em arquivos ".env" versionados ou nos logs dos workflows.

## Equipe

Projeto desenvolvido pelos integrantes do PET, sob orientação do professor responsável.
