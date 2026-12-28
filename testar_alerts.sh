#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
PSQL="docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U ids -d ids"
REDIS="docker compose exec -T redis redis-cli"

echo "==> Subindo postgres e redis"
docker compose up -d postgres redis
until docker compose exec -T postgres pg_isready -U ids -d ids >/dev/null 2>&1; do sleep 1; done

echo "==> Migrações"
if [ "$($PSQL -tAc "SELECT to_regclass('public.alerts') IS NOT NULL")" != "t" ]; then
  $PSQL < services/postgres/migrations/001_initial_schema.sql
fi
$PSQL < services/postgres/migrations/002_alerts_score_model_version.sql
$PSQL < services/postgres/migrations/003_ml_predictions.sql

echo "==> Subindo o serviço alerts"
docker compose --profile alerts up -d --build alerts
sleep 5

echo "==> Publicando mensagens de teste"
$REDIS XADD ids:ml_predictions '*' payload '{"src_ip":"10.0.0.1","src_port":4444,"dst_ip":"10.0.0.2","dst_port":80,"proto":"TCP","stime":1765706400,"prediction":1,"score":0.93,"model_name":"random_forest","model_version":"3"}' >/dev/null
$REDIS XADD ids:ml_predictions '*' payload '{"src_ip":"10.0.0.1","src_port":4444,"dst_ip":"10.0.0.2","dst_port":80,"proto":"TCP","stime":1765706400,"prediction":0,"score":0.40,"model_name":"random_forest","model_version":"3"}' >/dev/null
$REDIS XADD ids:suricata_alerts '*' payload '{"source":"regra","flow_id":"9001","timestamp":"2026-12-14T10:00:00+00:00","src_ip":"10.0.0.1","src_port":4444,"dst_ip":"10.0.0.2","dst_port":80,"proto":"TCP","signature_id":2009582,"signature":"ET SCAN Nmap","category":"Attempted Information Leak","severity":2,"action":"allowed"}' >/dev/null
$REDIS XADD ids:ml_predictions '*' payload "isso nao e json" >/dev/null
sleep 4

echo "==> Alertas no banco (mais recentes primeiro)"
$PSQL -c "SELECT a.id, a.source, a.signature, a.score, mv.model_name||' v'||mv.version AS modelo,
  f.src_ip||':'||f.src_port||' -> '||f.dst_ip||':'||f.dst_port AS fluxo
  FROM alerts a JOIN flows f ON f.id=a.flow_id
  LEFT JOIN model_versions mv ON mv.id=a.model_version_id
  ORDER BY a.id DESC LIMIT 10"

echo "==> Mensagens no dead-letter (esperado: 1 por execução)"
$REDIS XLEN alerts.dead

echo "==> Últimas linhas do log do serviço"
docker compose logs --tail 15 alerts

docker compose --profile alerts stop alerts