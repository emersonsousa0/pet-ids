# services/suricata/

Suricata em contêiner lendo PCAP com regras ET Open; gera `eve.json` com alertas e a
lista de quais ataques do ranking 80/20 (IDS 6) as regras cobrem e quais não.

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
