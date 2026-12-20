# services/capture/

Serviço em contêiner que captura tráfego (ao vivo em interface ou via replay de PCAP) com o Suricata, transforma eventos `flow` do `eve.json` nas colunas reproduzíveis do `docs/contracts/features_contract_v0.yaml` e publica os registros no Redis Streams (`XADD`).

Tasks relacionadas: IDS 12, 16, 27.

## Como executar

> **Nota (Windows / Git Bash):** prefixe os comandos com `MSYS_NO_PATHCONV=1` para evitar que o terminal converta caminhos POSIX do contêiner (como `/captures/...`) em caminhos locais do Windows (`C:/Program Files/Git/...`).

### 1. Subir o Redis
```bash
docker compose up -d redis