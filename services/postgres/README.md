
# PostgreSQL

Estrutura do banco de dados e migrações da aplicação IDS.

## Estrutura

A migração inicial cria:

- `flows`: fluxos de rede.
- `alerts`: alertas gerados pelo Suricata ou pelo ML.
- `model_versions`: versões dos modelos e suas métricas.
- `schema_migrations`: histórico de migrações aplicadas.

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
