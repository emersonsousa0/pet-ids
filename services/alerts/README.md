# services/alerts/

Serviço de alertas (IDS 20): une regras (Suricata) e ML, aplica o limiar e grava no PostgreSQL.

Tasks relacionadas: IDS 20.

## O que faz

Consome dois Redis Streams com um grupo de consumidores (`alerts`):

| Stream (padrão)     | Quem publica        | Regra aplicada                                   |
|---------------------|---------------------|--------------------------------------------------|
| `suricata.alerts`   | Suricata (IDS 18)   | Todo alerta de regra é gravado (`source=suricata`) |
| `flows.predictions` | Inferência (IDS 17) | Grava só se `score >= ALERT_THRESHOLD` (`source=ml`) |

Cada alerta gravado em `alerts` tem a **origem** (`source`), o **fluxo** (`flow_id`, compartilhado entre
regra e ML quando a 5-tupla + início coincidem) e, nos de ML, a **versão do modelo**
(`model_version_id` → `model_versions`) e o `score`.

O banco recusa alerta `ml` sem modelo e score (`alerts_ml_requires_model`).

## Contrato das mensagens

Cada mensagem do stream tem um único campo `payload` com JSON (ver `alerts_service/models.py`).
**Este contrato precisa ser confirmado com quem faz o IDS 17 e o IDS 18.**

```json
// flows.predictions
{"flow": {"src_ip": "10.0.0.1", "src_port": 4444, "dst_ip": "10.0.0.2", "dst_port": 80,
          "protocol": "tcp", "started_at": "2026-12-14T10:00:00+00:00"},
 "score": 0.93, "model_name": "random_forest", "model_version": "3", "label": "DoS"}

// suricata.alerts
{"flow": { ...mesmo formato... },
 "signature": "ET SCAN Nmap", "sid": 2009582, "severity": "high", "occurred_at": "..."}
```

## Garantias

- **Entrega ao-menos-uma-vez + idempotência:** `XACK` só depois do commit; reprocessar a mesma
  mensagem não duplica (`UNIQUE (source, stream_message_id)`).
- **Queda no meio:** ao iniciar, assume as pendentes do grupo (`XAUTOCLAIM`).
- **Mensagem inválida** (JSON ruim, campo faltando) vai para o stream `alerts.dead` e é confirmada,
  sem travar a fila. **Erro de banco** deixa a mensagem pendente para nova tentativa.

## Configuração (variáveis de ambiente)

`REDIS_URL`, `DATABASE_URL`, `RULE_STREAM`, `ML_STREAM`, `DEAD_STREAM`, `ALERTS_GROUP`,
`ALERTS_CONSUMER`, `ALERT_THRESHOLD` (0 a 1, padrão `0.5`), `BLOCK_MS`, `BATCH_SIZE`.

## Rodar

```bash
make up                                   # postgres + redis
for f in services/postgres/migrations/*.sql; do
  docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U ids -d ids < "$f"
done
docker compose --profile alerts up --build alerts
```

Enviar mensagens de teste:

```bash
docker compose exec redis redis-cli XADD flows.predictions '*' payload \
  '{"flow":{"src_ip":"10.0.0.1","src_port":4444,"dst_ip":"10.0.0.2","dst_port":80,"protocol":"tcp"},"score":0.93,"model_name":"rf","model_version":"3"}'
docker compose exec postgres psql -U ids -d ids -c "SELECT id, source, score, flow_id, model_version_id FROM alerts"
```

## Testes

```bash
pip install -r services/alerts/requirements-dev.txt
cd services/alerts
pytest                                                             # só a lógica (sem banco)
TEST_DATABASE_URL=postgresql://ids:ids_dev@localhost:5432/ids pytest   # inclui SQL real
```

Atenção: os testes com banco **apagam o schema `public`** do banco informado. Use um banco de teste.
