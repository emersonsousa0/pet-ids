# services/alerts/

Serviço de alertas (IDS 20): une regras (Suricata) e ML, aplica o limiar e grava no PostgreSQL.

Tasks relacionadas: IDS 20.

## O que faz

Consome dois Redis Streams com um grupo de consumidores (`alerts`):

| Stream (padrão)       | Quem publica               | Regra aplicada                                       | Contrato |
|-----------------------|----------------------------|------------------------------------------------------|----------|
| `ids:suricata_alerts` | capture / Suricata (IDS 16 e 18) | Todo alerta de regra é gravado (`source=suricata`) | confirmado (decisão de 16/12) |
| `ids:ml_predictions`  | Inferência (IDS 17)        | Vira alerta só se `score >= ALERT_THRESHOLD` (`source=ml`); toda predição é guardada em `ml_predictions`; `score` é a probabilidade de ataque (0 a 1) | confirmado (Paulo, 16/12) |

O stream `ids:flows` (features) **não** é lido por este serviço; ele alimenta a inferência.

Cada alerta gravado em `alerts` tem a **origem** (`source`), o **fluxo** (`flow_id`) e, nos de ML, a
**versão do modelo** (`model_version_id` → `model_versions`) e o `score`. O banco recusa alerta `ml` sem
modelo e score (`alerts_ml_requires_model`).

Predições abaixo do limiar não geram alerta, mas ficam em `ml_predictions` com o score e o limiar vigente
(migração 003, IDS 23). O dashboard precisa delas para a proporção normal × anômalo e a concordância.

### Como o fluxo é identificado

1. Com `flow_id` (do Suricata): ele é a chave (`flows.external_flow_id`); regra e ML com o mesmo
   `flow_id` compartilham **uma** linha em `flows`.
2. Sem `flow_id` (hoje é o caso das predições de ML, que chegam com `flow_id` vazio): reaproveita o fluxo
   mais recente com a **mesma 5-tupla** criado nos últimos `FLOW_MATCH_WINDOW_S` segundos (padrão 600).
   Se um alerta com `flow_id` chega depois, ele adota essa linha em vez de duplicar o fluxo.
3. Sem 5-tupla completa, nada é ligado: o alerta é gravado num fluxo próprio.

O item 2 é um contorno (heurística): pode ligar fluxos diferentes que reutilizam a mesma 5-tupla na
janela. O correto é o capture publicar o `flow_id` e a inferência repassá-lo (P12 no contrato).

## Contrato das mensagens

Cada mensagem do stream tem um único campo `payload` com JSON (ver `alerts_service/models.py` e
`docs/contracts/alerts_contract_v0.yaml`).

```json
// ids:suricata_alerts (confirmado; o contrato da IDS 16, redis_streams_v1.md, ainda não está publicado)
{"flow_id": "1234567890123456", "timestamp": "2026-12-16T14:00:00.123456+0000",
 "src_ip": "192.168.56.101", "src_port": 54321, "dst_ip": "192.168.56.102", "dst_port": 80,
 "proto": "TCP", "service": "http", "signature_id": 2001219,
 "signature": "ET SCAN Potential SSH Scan", "category": "Attempted Information Leak",
 "severity": 2, "action": "allowed"}

// ids:ml_predictions (confirmado; campos planos dentro de payload)
{"flow_id": "", "src_ip": "192.168.56.101", "src_port": 54321, "dst_ip": "192.168.56.102",
 "dst_port": 80, "proto": "TCP", "prediction": 1, "score": 1.0,
 "model_name": "ids-rf", "model_version": "1"}
```

Mapeamento do alerta de ML: `prediction` vai para `alerts.metadata`; a mensagem não traz rótulo nem horário,
então `signature` fica vazia e `occurred_at` é o horário de gravação.

Mapeamento do alerta de regra: `signature` → `alerts.signature`, `category` → `alerts.description`,
`severity` (inteiro) → `alerts.severity` como texto, `timestamp` → `alerts.occurred_at`;
`signature_id`, `category`, `action` e `service` ficam em `alerts.metadata`.

## Garantias

- **Entrega ao-menos-uma-vez + idempotência:** `XACK` só depois do commit; reprocessar a mesma
  mensagem não duplica (`UNIQUE (source, stream_message_id)`).
- **Queda no meio:** ao iniciar, assume as pendentes do grupo (`XAUTOCLAIM`).
- **Mensagem inválida** (JSON ruim, campo faltando) vai para o stream `alerts.dead` e é confirmada,
  sem travar a fila. **Erro de banco** deixa a mensagem pendente para nova tentativa.

## Configuração (variáveis de ambiente)

`REDIS_URL`, `DATABASE_URL`, `RULE_STREAM`, `ML_STREAM`, `DEAD_STREAM`, `ALERTS_GROUP`,
`ALERTS_CONSUMER`, `ALERT_THRESHOLD` (0 a 1, padrão `0.5`), `FLOW_MATCH_WINDOW_S`, `BLOCK_MS`, `BATCH_SIZE`.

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
docker compose exec redis redis-cli XADD ids:ml_predictions '*' payload \
  '{"flow_id":"","src_ip":"192.168.56.101","src_port":54321,"dst_ip":"192.168.56.102","dst_port":80,"proto":"TCP","prediction":1,"score":0.93,"model_name":"ids-rf","model_version":"1"}'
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
