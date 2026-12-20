# services/suricata/

Suricata em contêiner lendo PCAP com regras ET Open; gera `eve.json` com alertas e a
lista de quais ataques do ranking 80/20 (IDS 6) as regras cobrem e quais não. Os
alertas também são publicados no Redis Streams (`ids:suricata_alerts`).

Tasks relacionadas: IDS 14, 18.

## O que está fixado

| Item | Valor | Onde |
|---|---|---|
| Suricata | 8.0.3 RELEASE (mesma versão da implementação da IDS 5) | `Dockerfile` |
| Imagem base | `jasonish/suricata:8.0.3@sha256:3f7b2f06…` (fixada por digest) | `Dockerfile` |
| Configuração | `suricata.yaml` padrão da imagem, sem edição | imagem + `ids-suricata` |
| Opções de leitura | `-k none --runmode single --set outputs.1.eve-log.community-id=true` | `ids-suricata` |
| Regras | ET Open via `suricata-update`; versão e sha256 gravados em `regras.lock.json` | `ids-suricata regras` |

A versão do Suricata usada pelo grupo parceiro na criação do dataset não aparece no
artigo (ver `docs/Relatorio_Tecnico_IDS5-1.md`, seção 7). Por isso a referência é a
versão 8.0.3, a mesma da implementação complementar da IDS 5.

## Como usar

Pré-requisito: Docker (o mesmo do `make up`). O serviço fica no perfil `suricata` do
`docker-compose.yml` e não sobe com `make up`: ele roda sob demanda e termina.

Com make (Linux, macOS, WSL, Git Bash):

```bash
make suricata-regras                         # baixa o ET Open e grava o lock
make suricata-pcap PCAP=meu_arquivo.pcap     # processa data/pcap/meu_arquivo.pcap
make suricata-demo                           # gera o PCAP sintético e processa nos dois perfis
```

Windows (PowerShell) sem make:

```powershell
docker compose build suricata
docker compose run --rm suricata regras
docker compose run --rm suricata pcap meu_arquivo.pcap
docker compose run --rm suricata pcap-sintetico
$env:REDE_PERFIL = "laboratorio"; docker compose run --rm suricata pcap sintetico_pareto.pcap; Remove-Item Env:REDE_PERFIL
```

Os PCAPs ficam em `data/pcap/` e a saída em `data/suricata/<nome-do-pcap>/` (os dois
diretórios ficam fora do Git). Se as regras ainda não foram instaladas, o subcomando
`pcap` instala antes de processar.

## Saída de cada execução

| Arquivo | Conteúdo |
|---|---|
| `eve.json` | eventos do Suricata (`alert`, `flow`, `http`, `dns`, `ftp`, `tls`, `stats`…) |
| `fast.log` | alertas em uma linha cada |
| `cobertura_pareto.md` / `.json` | status de cada categoria do ranking 80/20, alertas e regras de referência |
| `execucao.json` | manifesto: versão, imagem, sha256 do PCAP, do `suricata.yaml` e do `suricata.rules`, lock do ET Open, opções e regras carregadas |
| `config-efetiva.txt` | configuração efetiva (`--dump-config`) para comparar execuções |
| `suricata.log`, `stats.log` | logs do motor |

O mesmo `eve.json` alimenta as regras (eventos `alert`) e as colunas do modelo
(eventos `flow`, usados pelo conversor da IDS 12).

## Publicação dos alertas no Redis Streams (IDS 18)

No fim do subcomando `pcap`, o `publisher.py` lê o `eve.json` e publica cada evento
`alert` no stream `ids:suricata_alerts`, consumido pelo serviço `alerts` (IDS 20). Os
outros eventos (`flow`, `http`, `stats`…) não são publicados.

- **Quando publica:** sempre que `REDIS_URL` está definida. No `docker-compose.yml` o
  padrão é `redis://redis:6379/0`, e o `docker compose run suricata` sobe o Redis antes
  (`depends_on` com healthcheck).
- **Sem publicar:** `docker compose run --rm -e REDIS_URL= suricata pcap meu_arquivo.pcap`.
  O script avisa "REDIS_URL nao configurada" e segue.
- **Se o Redis falhar:** o script imprime o erro e o aviso "falha ao publicar no Redis;
  a saida local foi mantida", e a execução termina com código 0. O `eve.json` e os
  demais arquivos continuam em `data/suricata/<nome>/`.
- **Saída:** uma linha com a contagem, por exemplo `{"alerts": 1517, "ignored": 4665}`.
  `ignored` soma os eventos que não são `alert` e as linhas com JSON inválido.

### Formato da mensagem

Cada `XADD` tem um único campo, `payload`, com um JSON UTF-8 de 13 campos planos. A
definição completa, com tipo, origem no `eve.json` e valor quando o campo falta, está em
[`docs/contracts/redis_streams_v1.md`](../../docs/contracts/redis_streams_v1.md).

```json
{"flow_id": "1234567890123456", "timestamp": "2026-12-16T14:00:00.123456+0000",
 "src_ip": "192.168.56.101", "src_port": 54321, "dst_ip": "192.168.56.102", "dst_port": 80,
 "proto": "TCP", "service": "http", "signature_id": 2001219,
 "signature": "ET SCAN Potential SSH Scan", "category": "Attempted Information Leak",
 "severity": 2, "action": "allowed"}
```

Na prática: `service` vem `null` na maioria dos alertas (só é preenchido quando o
Suricata já identificou o protocolo de aplicação); alertas ICMP vão com portas `0`.

### Publicar um `eve.json` que já existe

```bash
docker compose run --rm -T --entrypoint python3 suricata /opt/ids/publisher.py \
    --eve-file /saida/sintetico_pareto-laboratorio/eve.json
```

O publicador não guarda estado: rodar de novo sobre o mesmo `eve.json` (ou reprocessar
o mesmo PCAP) publica os mesmos alertas outra vez.

### Conferir o que chegou no Redis

```bash
docker compose exec redis redis-cli XLEN ids:suricata_alerts           # total de mensagens
docker compose exec redis redis-cli XRANGE ids:suricata_alerts - + COUNT 2
docker compose exec redis redis-cli XREVRANGE ids:suricata_alerts + - COUNT 1
```

Logo após uma execução, o aumento do `XLEN` tem que ser igual ao número de alertas do
`eve.json` (`eventos_por_tipo.alert` no `execucao.json`).

### Testes

| Arquivo | O que cobre | Precisa de Redis |
|---|---|---|
| `test_publisher.py` | conversão básica, publicação e leitura do `eve.json` | não |
| `test_publisher_bordas.py` | payload contra o contrato (chaves, ordem, tipos), ICMP sem porta, campos ausentes, JSON inválido, UTF-8, reprocessamento, `main()` com Redis fora | não |
| `test_integracao_redis.py` | XLEN = alertas do `eve.json`, mensagens no contrato, ordem, reprocessamento, Redis inacessível e, com Python 3.11+ e `services/alerts` presente, validação com o `SuricataAlert` da IDS 20 | sim (pula sem `REDIS_URL`) |

O teste de integração usa um stream próprio (`ids:teste:suricata_alerts:<uuid>`) e o
apaga no fim. Ele lê o `eve.json` de `IDS18_EVE`, se definido, ou o do PCAP sintético no
perfil laboratório; se nenhum existir, gera um pequeno.

```bash
make suricata-test
```

Windows (PowerShell) sem make:

```powershell
docker compose run --rm -T -v "${PWD}:/repo" -w /repo -e PYTHONDONTWRITEBYTECODE=1 `
    --entrypoint python3 suricata -m unittest -v services.suricata.test_publisher `
    services.suricata.test_publisher_bordas services.suricata.test_integracao_redis
```

Só os testes sem Redis, com qualquer Python 3.9+ na raiz do repositório:
`python -m unittest services.suricata.test_publisher services.suricata.test_publisher_bordas`.

## Cobertura do ranking 80/20

`cobertura_pareto.py` classifica cada fluxo do `eve.json` com a mesma heurística de
`scripts/analise_pareto.py` (protocolo + porta de destino) e atribui cada alerta à
categoria do fluxo em que disparou. Status possíveis:

- **Coberta:** ao menos um alerta de regra ET Open (`ET …` ou `GPL …`).
- **Só eventos do motor:** apenas alertas `SURICATA …` (anomalia de protocolo).
- **Não coberta:** há fluxos da categoria e nenhum alerta.
- **Sem fluxo no eve.json:** não dá para avaliar. O PCAP não tem esse tráfego ou o
  Suricata não cria fluxo para o protocolo (IGMP, por exemplo).

O relatório também mostra, por categoria, se algumas regras de referência do ET Open
estão habilitadas, desabilitadas (comentadas) ou ausentes no ruleset.

## Perfil de rede (`REDE_PERFIL`)

No `suricata.yaml` padrão, `HOME_NET` inclui `192.168.0.0/16` e `EXTERNAL_NET` é
`!$HOME_NET`. No laboratório (atacante e alvo em `192.168.56.0/24`) os dois ficam em
`HOME_NET`, e as regras `$EXTERNAL_NET -> $HOME_NET`, que são a maioria das regras de
ataque, não disparam.

- `padrao` (default): `suricata.yaml` sem alteração.
- `laboratorio`: acrescenta `--set vars.address-groups.EXTERNAL_NET=any`. A saída vai
  para `data/suricata/<nome>-laboratorio/`.

O perfil usado fica registrado no `execucao.json` e no `cobertura_pareto.md`.

## Repetir com as mesmas regras

O ET Open muda todo dia. O subcomando `regras` copia o tarball baixado para
`data/suricata/regras/emerging.rules-<versao>.tar.gz`. Para reinstalar exatamente as
mesmas regras (o sha256 do `suricata.rules` é o mesmo):

```bash
ET_OPEN_URL=file:///saida/regras/emerging.rules-11345.tar.gz docker compose run --rm suricata regras
```

## PCAP sintético

`lab/gera_pcap_sintetico.py` escreve um PCAP com um cenário por categoria do ranking
(ping sweep e flood ICMP, SYN flood na 53, nmap `-sS`, nikto/sqlmap/Tomcat, força bruta
FTP, varredura UDP e IGMP). Ele não envia pacotes e gera sempre o mesmo arquivo. Serve
para testar o pipeline enquanto não há PCAP real do laboratório (IDS 26/31).
