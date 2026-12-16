# Contrato de Redis Streams — Pipeline PET-IDS (v1)

Este documento define os nomes dos Streams no Redis e o formato dos payloads publicados pelo serviço `capture` (IDS 16) a partir do `eve.json` do Suricata.

## Conexão

- **Host/Porta padrão:** `redis:6379` (via Docker Compose) ou `127.0.0.1:${REDIS_PORT:-6379}`
- **Formato das entradas no Stream:** cada mensagem publicada via `XADD` possui um campo `payload` contendo uma string JSON UTF-8.

---

## Streams publicados pelo `capture`

### 1. `ids:flows`

Fluxos de rede extraídos de eventos `event_type == "flow"` do `eve.json` do Suricata, normalizados para as colunas do contrato de features ([`features_contract_v0.yaml`](./features_contract_v0.yaml)).

**Consumidores previstos:** `inference` (IDS 17/36) e `alerts` (IDS 20, se precisar correlacionar fluxo).

**Exemplo de `payload` JSON:**

```json
{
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
