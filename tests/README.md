# Guia: como executar os testes

## 1. O que você vai rodar

A pasta `tests/` tem **198 testes** que cobrem os scripts, o serviço de captura, o serviço de inferência, as migrações do banco, os contratos entre serviços e um **teste de integração** que leva um PCAP pequeno até os alertas gravados no PostgreSQL. Os testes usam só o `unittest` do Python.

Existem três níveis de execução. Comece pelo nível 1 e suba quando precisar:

| Nível | O que precisa | O que roda | Resultado esperado |
| --- | --- | --- | --- |
| 1. Básico | Só o Python | Testes dos scripts, capture, PCAP e análise do SQL | `OK` com vários testes `skipped` |
| 2. Com pacotes | Python + `pip install` | Inclui inferência e contratos entre serviços | `OK` com 32 `skipped` |
| 3. Completo | Nível 2 + PostgreSQL no Docker | Inclui migrações em banco real e o teste de integração | `OK`, `Ran 198 tests`, sem `skipped` |

Teste pulado (`skipped`) não é erro: significa que faltou algo para rodá-lo, e o motivo aparece quando você usa `-v`.


## 2. Passo a passo

### Passo 1: entrar na raiz e atualizar

```bash
cd ~/caminho/para/pet-ids
git pull
```

### Passo 2: criar e ativar o ambiente virtual (uma vez)

Linux, macOS ou WSL:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

O prompt passa a mostrar `(.venv)`. Sempre ative o ambiente antes de rodar os testes.

### Passo 3: rodar o nível 1 (sem instalar nada)

```bash
python -m unittest discover -s tests -v
```

Com `make`, o equivalente é `make test`. No final você deve ver `OK (skipped=72)`. Se aparecer `FAILED`, vá para a seção 5.

### Passo 4: instalar as dependências (uma vez)

```bash
python -m pip install -r requirements-dev.txt
```

Isso instala `redis`, `psycopg`, `pydantic`, `pytest`, `fakeredis` e `pyyaml` nas versões fixadas pelo serviço de alertas. É normal o `pip` trocar versões que você já tinha (por exemplo `pytest` e `psycopg`) dentro do `.venv`.

Rode de novo o comando do Passo 3. Agora devem rodar também os testes de inferência e de contratos, e o final deve ser `OK (skipped=32)`.

### Passo 5: subir o PostgreSQL de testes (nível 3)

```bash
docker compose up -d --wait postgres
docker compose exec postgres pg_isready -U ids -d ids
```

A segunda linha deve responder `accepting connections`.

**Use um banco separado para os testes.** Crie-o uma vez:

```bash
docker compose exec postgres psql -U ids -d ids -c "CREATE DATABASE ids_test"
```

Por que separado: os testes do serviço de alertas apagam e recriam o esquema `public` do banco informado, e o teste da migração 002 precisa de um banco sem as migrações aplicadas. No banco `ids_test`, nada disso afeta os seus dados de desenvolvimento.

### Passo 6: rodar o nível 3 (suíte completa)

Linux, macOS ou WSL:

```bash
export TEST_DATABASE_URL=postgresql://ids:ids_dev@localhost:5432/ids_test
python -m unittest discover -s tests -v
```

Windows (PowerShell):

```powershell
$env:TEST_DATABASE_URL = "postgresql://ids:ids_dev@localhost:5432/ids_test"
python -m unittest discover -s tests -v
```

O resultado esperado é `Ran 198 tests` e `OK`, sem `skipped`. O teste de integração leva alguns segundos a mais que os outros.

Se você mudou usuário, senha ou porta no arquivo `.env`, use os mesmos valores na URL: `postgresql://USUARIO:SENHA@localhost:PORTA/ids_test`.

### Passo 7: conferir o estilo do código (antes de abrir PR)

```bash
make lint
```

Isso roda o Ruff dentro de um contêiner (precisa do Docker). Para corrigir automaticamente: `docker compose run --rm tools check --fix .` e `docker compose run --rm tools format .`.

## 3. Rodar só uma parte

Trocar `-s tests` por um arquivo, classe ou teste específico:

```bash
# um arquivo
python -m unittest discover -s tests -p "test_capture_stream.py" -v

# só os testes que contenham uma palavra no nome
python -m unittest discover -s tests -k ping -v

# só o teste de integração (precisa do nível 3)
python -m unittest discover -s tests -p "test_integracao_pipeline_real.py" -v
```

**Testes que cada serviço mantém ao lado do código** (rodam com `pytest`, no ambiente com as dependências instaladas):

```bash
python -m pytest -v services/capture services/inference \
  services/suricata/test_publisher.py services/suricata/test_publisher_bordas.py

# serviço de alertas (APAGA o esquema public do banco informado: use o ids_test)
cd services/alerts
TEST_DATABASE_URL=postgresql://ids:ids_dev@localhost:5432/ids_test python -m pytest -v
```

O `make suricata-test` roda os testes do publicador do Suricata dentro do contêiner; veja `services/suricata/README.md`.

## 4. Variáveis de ambiente

| Variável | Para quê | Obrigatória? |
| --- | --- | --- |
| `TEST_DATABASE_URL` | URL do PostgreSQL 15+ para os testes de migração e de integração | Só no nível 3 |
| `IDS_EVE` | Caminho de um `eve.json` de uma execução real do Suricata, usado no teste de integração no lugar do `eve.json` simulado | Não |

Exemplo com `eve.json` real:

```bash
IDS_EVE=data/suricata/sintetico_pareto-laboratorio/eve.json python -m unittest discover -s tests -p "test_integracao_pipeline_real.py" -v
```

Nesse modo, as contagens exatas do cenário simulado (27 alertas de regra e 2 de ML) são puladas, e os demais testes continuam valendo.

## 5. Problemas comuns

| O que aparece | Causa | O que fazer |
| --- | --- | --- |
| `make: *** Sem regra para processar o alvo 'test'` | Você está fora da raiz, ou o `Makefile` não tem o alvo `test` | Vá para a raiz (`cd ..`). Se persistir, use `python -m unittest discover -s tests -v`. |
| `ModuleNotFoundError` | Ambiente virtual não ativado, ou dependências não instaladas | Ative o `.venv` (Passo 2) e rode o Passo 4. |
| `psycopg.OperationalError: ... Connection refused` | PostgreSQL desligado, ou porta diferente | `docker compose up -d --wait postgres`; confira a porta com `docker compose ps`. |
| `database "ids_test" does not exist` | Banco de testes não criado | Rode o comando `CREATE DATABASE` do Passo 5. |
| `password authentication failed` | Usuário ou senha diferentes dos da URL | Veja `.env` e ajuste a URL. |
| Muitos `skipped` | Faltam pacotes ou `TEST_DATABASE_URL` | Rode com `-v` e leia o motivo ao lado de cada `skipped`. |
| Falha em `test_rejeita_alerta_de_ml_sem_modelo_ou_sem_score` | O banco já tinha as migrações aplicadas | Use o banco limpo `ids_test`. |
| Integração pulada com `python 3.11 ou superior` | Python antigo | Use Python 3.11 ou mais novo. |
| `ImportError: No module named services` | Rodou fora da raiz | Volte para a raiz do repositório. |
| Sobrou esquema `teste_...` ou `pipeline_...` no banco | Execução interrompida no meio | Veja abaixo. |

**Limpar esquemas que sobraram** (só no banco de testes):

```bash
docker compose exec postgres psql -U ids -d ids_test -c "\dn"
docker compose exec postgres psql -U ids -d ids_test -c "DROP SCHEMA teste_abc123 CASCADE"
```

Ou apague o banco todo e crie de novo: `DROP DATABASE ids_test` seguido de `CREATE DATABASE ids_test`.

## 6. O que os testes fazem no seu banco

Cada teste de migração ou de integração cria um **esquema temporário** com nome aleatório, aplica as migrações dentro dele e o apaga no final. Eles não tocam no esquema `public`. Mesmo assim, use sempre o `ids_test` por causa dos testes do serviço de alertas, que apagam o `public`.

## 7. No CI

O job `testes` do GitHub Actions faz o mesmo que o nível 3 de forma automática: sobe um PostgreSQL 16, instala `requirements-dev.txt`, roda `tests/` e os testes de capture, inference e do publicador. Se o seu PR passar localmente no nível 3, deve passar no CI.

## 8. Resumo de comandos

```bash
cd pet-ids && source .venv/bin/activate
python -m pip install -r requirements-dev.txt
docker compose up -d --wait postgres
export TEST_DATABASE_URL=postgresql://ids:ids_dev@localhost:5432/ids_test
python -m unittest discover -s tests -v
```
