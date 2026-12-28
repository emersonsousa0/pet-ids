
# PostgreSQL

Estrutura do banco de dados e migrações da aplicação IDS.

## Estrutura

A migração inicial cria:

- `flows`: fluxos de rede.
- `alerts`: alertas gerados pelo Suricata ou pelo ML.
- `model_versions`: versões dos modelos e suas métricas.
- `schema_migrations`: histórico de migrações aplicadas.

A migração `002_alerts_score_model_version` (IDS 20) acrescenta a `alerts` as colunas `score`,
`model_version_id` e `stream_message_id`, além de índices únicos que evitam duplicar alertas e fluxos.
Requer PostgreSQL 15 ou superior (a imagem do compose é a 16).

A migração `003_ml_predictions` (IDS 23) cria `ml_predictions`, com todas as predições de ML, inclusive as
abaixo do limiar. Ela alimenta a proporção normal × anômalo e a concordância no Grafana.
**Aplique-a antes de atualizar o serviço `alerts`**, que passa a gravar nessa tabela.

## Executar PostgreSQL

Na raiz do projeto:

```powershell
$env:POSTGRES_PORT="5433"
docker compose up -d postgres
```

## Aplicar migração inicial

```powershell
Get-Content .\services\postgres\migrations\001_initial_schema.sql -Raw | docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U ids -d ids
```

A migração registra sua versão na tabela `schema_migrations`.

## Testar a estrutura

```powershell
docker compose exec postgres psql -U ids -d ids -c "\dt"
```
