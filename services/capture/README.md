# services/capture/

Captura de tráfego (interface ao vivo ou replay de PCAP) com Suricata, transformando `eve.json` nas colunas do contrato e publicando no Redis Streams.

Tasks relacionadas: IDS 12, 16, 27.

## Contrato de Streams

Consulte [`docs/contracts/redis_streams_v1.md`](../../docs/contracts/redis_streams_v1.md):
- `ids:flows` — eventos `flow` transformados para as colunas do contrato.
- `ids:suricata_alerts` — eventos `alert` gerados pelas regras do Suricata.

## Execução via Docker Compose

Replay de PCAP (padrão):
```bash
docker compose run --rm capture
```

Captura ao vivo em interface:
```bash
CAPTURE_MODE=live CAPTURE_INTERFACE=eth0 docker compose run --rm capture
```
