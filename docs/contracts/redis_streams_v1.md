# Contrato de Redis Streams — Pipeline PET-IDS (v1)

Este documento define os nomes dos Streams no Redis e o formato dos payloads gerados a
partir do `eve.json` do Suricata.

| Stream | Publicado por | Consumido por |
|---|---|---|
| `ids:flows` | `capture` (IDS 16) | `inference` (IDS 17/36), `alerts` (IDS 20) |
| `ids:suricata_alerts` | `services/suricata/publisher.py` (IDS 18) | `alerts` (IDS 20) |

## Conexão

- **Host/Porta padrão:** `redis:6379` (via Docker Compose) ou `127.0.0.1:${REDIS_PORT:-6379}`
- **Formato das entradas no Stream:** cada mensagem publicada via `XADD` possui um campo `payload` contendo uma string JSON UTF-8.

---

## Streams

### 1. `ids:flows`

Fluxos de rede extraídos de eventos `event_type == "flow"` do `eve.json` do Suricata, normalizados para as colunas do contrato de features ([`features_contract_v0.yaml`](./features_contract_v0.yaml)).

**Consumidores previstos:** `inference` (IDS 17/36) e `alerts` (IDS 20, se precisar correlacionar fluxo).

**Exemplo de `payload` JSON:**

```json
{
  "source": "regra",
  "flow_id": "1234567890123456",
  "timestamp": "2026-12-16T14:00:00.123456+0000",
  "src_ip": "192.168.56.101",
  "src_port": 54321,
  "dst_ip": "192.168.56.102",
  "dst_port": 80,
  "stime": 1797429600.123456,
  "ltime": 1797429601.623456,
  "proto": "TCP",
  "state": "closed",
  "service": "http",
  "dur": 1.5,
  "sbytes": 1200,
  "dbytes": 3400,
  "spkts": 10,
  "dpkts": 12,
  "sload": 800.0,
  "dload": 2266.666667,
  "smeansz": 120.0,
  "dmeansz": 283.333333,
  "is_sm_ips_ports": 0
}
```

### 2. `ids:suricata_alerts`

Alertas gerados pelas regras do Suricata (`event_type == "alert"` no `eve.json`).

**Consumidores previstos:** `alerts` (IDS 20).

**Exemplo de `payload` JSON:**

```json
{
  "source": "regra",
  "flow_id": "1234567890123456",
  "timestamp": "2026-12-16T14:00:00.123456+0000",
  "src_ip": "192.168.56.101",
  "src_port": 54321,
  "dst_ip": "192.168.56.102",
  "dst_port": 80,
  "proto": "TCP",
  "service": "http",
  "signature_id": 2001219,
  "signature": "ET SCAN Potential SSH Scan",
  "category": "Attempted Information Leak",
  "severity": 2,
  "action": "allowed"
}
```

**Campos e origem no `eve.json`** (conversão em `transform_alert`, `services/suricata/publisher.py`):

| Campo | Tipo | Origem no evento `alert` | Quando falta no evento |
|---|---|---|---|
| `source` | string | fixo: `"regra"` (o `alerts` ignora o campo e grava `suricata`) | sempre presente |
| `flow_id` | string | `flow_id` (inteiro convertido em texto) | `""` |
| `timestamp` | string | `timestamp` (formato do Suricata, ex.: `…+0000`) | `""` |
| `src_ip` | string | `src_ip` | `""` |
| `src_port` | int | `src_port` | `0` |
| `dst_ip` | string | `dest_ip` | `""` |
| `dst_port` | int | `dest_port` | `0` |
| `proto` | string | `proto` em maiúsculas | `"UNKNOWN"` |
| `service` | string ou `null` | `app_proto` | `null` |
| `signature_id` | int | `alert.signature_id` | `0` |
| `signature` | string | `alert.signature` | `""` |
| `category` | string | `alert.category` | `""` |
| `severity` | int | `alert.severity` | `0` |
| `action` | string | `alert.action` | `"allowed"` |

Observações:

- `service` vem `null` na maior parte dos alertas: o Suricata só preenche `app_proto` no
  alerta quando já identificou o protocolo de aplicação do fluxo. Consumidores devem
  aceitar `null`.
- Alertas ICMP não têm porta no `eve.json`; `src_port` e `dst_port` vão como `0`.
- O publicador não guarda estado: processar o mesmo `eve.json` de novo publica os mesmos
  alertas de novo, com IDs de mensagem diferentes. Onde tratar a duplicata (publicador
  ou consumidor) ainda está em aberto; ver `docs/experimentos/ids-18-suricata-redis.md`.
- O nome do stream pode ser trocado com a variável `REDIS_ALERTS_STREAM` (usado nos
  testes de integração); o padrão é `ids:suricata_alerts`.
