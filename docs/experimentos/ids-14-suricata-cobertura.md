# IDS 14: Suricata em contêiner e cobertura das regras ET Open no ranking 80/20

**Issue:** `[IDS 14]` Como analista de segurança, quero o Suricata em contêiner lendo o
mesmo PCAP com regras ET Open, para ter a detecção baseada em regras.
**Frente:** Rede | **MoSCoW:** Must | **Estimativa:** G (5 pontos)

**Critério de aceitação:** dado um PCAP, quando o Suricata o processa com a mesma versão
e configuração usadas na criação do dataset, então gera `eve.json` com alertas e há lista
de quais ataques do ranking 80/20 as regras cobrem e quais não.

## 1. Ambiente

| Item | Valor |
|---|---|
| Suricata | 8.0.3 RELEASE |
| Imagem | `jasonish/suricata:8.0.3@sha256:3f7b2f06e4667e4149deb34c52f278213a4a9b74bf926939aa5cbfc6c595dca0` |
| `suricata.yaml` | padrão da imagem, sha256 `4a089021…13b5d` |
| Regras | ET Open versão 11345 (regra mais recente: 2026-11-30) |
| `suricata.rules` | 69.573 regras, 53.598 habilitadas, 0 com falha; sha256 `8b509a87…54cbc8` |
| Opções | `-k none --runmode single --set outputs.1.eve-log.community-id=true` |

**Sobre "mesma versão e configuração do dataset":** o artigo do grupo parceiro não informa
a versão do Suricata nem o `suricata.yaml` usados (ver `docs/Relatorio_Tecnico_IDS5-1.md`,
seção 7). A referência adotada é a da IDS 5: Suricata 8.0.3 com o `suricata.yaml` padrão.
Versão, imagem, hashes e opções ficam no `execucao.json` de cada execução, então qualquer
execução pode ser comparada com outra. Quando o grupo informar a configuração original,
basta trocar a imagem/opções e repetir.

## 2. PCAP usado

Ainda não há PCAP do laboratório nem do grupo parceiro (o dataset do Kaggle só traz CSV).
Para testar, foi usado um PCAP sintético gerado por `lab/gera_pcap_sintetico.py`, com um
cenário por categoria do ranking da IDS 6. O gerador não envia pacotes e é determinístico
(sha256 `48d3df68…d5edd`, 11.627 pacotes).

| Categoria (IDS 6) | Cenário sintético | Pacotes |
|---|---|---:|
| ICMP Flood / Ping Sweep | `nmap -sn` em 192.168.56.0/24, ping flood (1.500) e ICMP de 1.400 bytes | 3.457 |
| TCP Porta 53 (DNS / Flood) | SYN flood na porta 53 (padrão `hping3`) | 5.000 |
| TCP Varredura / Port Scan | `nmap -sS` em 1-1024 (sem 21/53/80, que são de outras categorias) | 2.051 |
| Web / HTTP | nikto, sqlmap (SQLi no DVWA/Mutillidae) e Tomcat manager com Basic Auth | 110 |
| FTP / Brute Force | 30 logins inválidos no vsftpd (padrão `hydra`) | 600 |
| Tráfego UDP | `nmap -sU` com sondas DNS `version.bind`, SNMP `public`, NBNS e NTP | 404 |
| Outros Protocolos | IGMPv2 membership report | 5 |

Atacante `192.168.56.102`, alvo `192.168.56.101`, a mesma rede Host-Only do artigo.

## 3. Resultado

Os relatórios completos estão em `docs/metrics/ids-14/`.

### 3.1 Perfil `padrao` (`suricata.yaml` sem alteração)

| # | Categoria | 80/20 | Status | Fluxos | Alertas ET Open |
|---:|---|:---:|---|---:|---:|
| 1 | ICMP Flood / Ping Sweep | SIM | Não coberta | 254 | 0 |
| 2 | TCP Porta 53 (DNS / Flood) | SIM | Não coberta | 3.000 | 0 |
| 3 | TCP Varredura / Port Scan | SIM | Não coberta | 1.021 | 0 |
| 4 | Web / HTTP | NÃO | Coberta* | 11 | 1 |
| 5 | FTP / Brute Force | NÃO | Não coberta | 30 | 0 |
| 6 | Tráfego UDP | NÃO | Não coberta | 204 | 0 |
| 7 | Registros Anômalos (Proto 0) | NÃO | Sem fluxo | 0 | 0 |
| 8 | Outros Protocolos (IGMP) | NÃO | Sem fluxo | 0 | 0 |

\* Só 1 alerta informativo (`ET INFO Outgoing Basic Auth…`, regra `$HOME_NET -> any`).

**Por quê:** no `suricata.yaml` padrão, `HOME_NET` inclui `192.168.0.0/16`. Atacante e alvo
estão os dois em `HOME_NET`, e quase todas as regras de ataque são
`$EXTERNAL_NET -> $HOME_NET`. Com a configuração padrão, o ataque de dentro da rede
Host-Only praticamente não gera alertas.

### 3.2 Perfil `laboratorio` (`EXTERNAL_NET=any`)

| # | Categoria | 80/20 | Status | Fluxos | Alertas ET Open | Assinaturas |
|---:|---|:---:|---|---:|---:|---|
| 1 | ICMP Flood / Ping Sweep | SIM | Coberta (fraca) | 254 | 1.500 | `GPL ICMP PING *NIX` (2100366) |
| 2 | TCP Porta 53 (DNS / Flood) | SIM | **Não coberta** | 3.000 | 0 | — |
| 3 | TCP Varredura / Port Scan | SIM | **Não coberta** | 1.021 | 0 | — |
| 4 | Web / HTTP | NÃO | Coberta | 11 | 9 | Nikto (2002677), Sqlmap (2008538), SQLi `SELECT USER` (2010963), `/etc/passwd` na URI (2049400), Tomcat admin (2009217) e mais 2 |
| 5 | FTP / Brute Force | NÃO | Coberta | 30 | 6 | `ET SCAN Potential FTP Brute-Force attempt response` (2002383) |
| 6 | Tráfego UDP | NÃO | Coberta | 204 | 2 | SNMP `public` (2101411), DNS `version.bind` (2101616) |
| 7 | Registros Anômalos (Proto 0) | NÃO | Sem fluxo | 0 | 0 | — |
| 8 | Outros Protocolos (IGMP) | NÃO | Sem fluxo | 0 | 0 | — |

### 3.3 Lista: o que as regras ET Open cobrem no ranking 80/20

Com o perfil `laboratorio` e o PCAP sintético:

**Prioritárias (top 80% do impacto CIA):**

- **ICMP Flood / Ping Sweep: coberta parcialmente.** Só o ping do Linux dispara
  (`GPL ICMP PING *NIX`, regra informativa que dá 1 alerta por pacote). O ping sweep do
  nmap (`GPL SCAN PING NMAP`, 2100469) e o ping genérico (2100384) existem, mas vêm
  desabilitados. Nenhuma regra mede volume, então o flood não é detectado como flood.
- **TCP Porta 53 (DNS / Flood): não coberta.** O ET Open não tem regra genérica de SYN
  flood. As referências encontradas (`GPL DNS zone transfer TCP` 2100255 e
  `ET DOS Potential Tsunami SYN Flood` 2019404) vêm desabilitadas.
- **TCP Varredura / Port Scan: não coberta.** As regras de varredura do nmap
  (`ET SCAN NMAP -sS window 1024/2048/3072/4096`, `-f -sV`, `GPL SCAN nmap TCP`) existem,
  mas as seis vêm desabilitadas.

**Demais categorias:** Web/HTTP, FTP/Brute Force e UDP cobertas. Proto 0 e Outros
Protocolos não puderam ser avaliadas: Proto 0 é um artefato do dataset (não é tráfego) e o
Suricata não cria fluxo para IGMP.

## 4. Conclusões

1. O contêiner atende ao critério: lê o PCAP, gera `eve.json` com alertas e a lista de
   cobertura por categoria. Ela é gerada automaticamente em `cobertura_pareto.md`.
2. **As três categorias prioritárias do ranking são as mais fracas na detecção por
   regras.** São ataques volumétricos ou de varredura, que o ET Open trata com poucas
   regras, a maioria desabilitada por padrão. Isso reforça o papel do modelo de ML
   (ADR-003, detecção em paralelo) justamente nessas categorias.
3. **A configuração de rede decide o resultado.** Com o `suricata.yaml` padrão, o tráfego
   do laboratório quase não gera alertas. Se o dataset foi gerado assim, os alertas do
   Suricata dificilmente foram a origem do `Label` (ponto em aberto na IDS 5/ADR-001).
4. A execução é reprodutível: reinstalar as regras a partir do tarball arquivado gera o
   mesmo sha256 do `suricata.rules`, e reprocessar o PCAP dá a mesma cobertura (1.517
   alertas nas duas execuções).

## 4.1 Compatibilidade com a IDS 12 (versão do Suricata)

A IDS 12 usou o Suricata 6.0.4 (padrão do `apt` do Ubuntu 22.04 no `ids-sensor`), e esta
entrega usa o 8.0.3. O mesmo PCAP foi processado em 6.0.4, 7.0.3 (versão do `apt` do
Ubuntu 24.04, sistema do sensor original segundo o artigo) e 8.0.3, e os três `eve.json`
passaram pelo conversor da IDS 12. Resultado: **as 20 colunas do CSV saíram idênticas nas
4.520 linhas** nas três comparações. A proposta de versão de referência e a regra para
manter a compatibilidade estão no `docs/decisions/ADR-004-versao-suricata.md`. As
evidências estão em `docs/metrics/ids-14/paridade/`.

## 5. Limitações

- O PCAP é sintético. Ele imita o padrão das ferramentas, mas não substitui um PCAP real
  do laboratório (IDS 26/31). Assinaturas que dependem de detalhes que o gerador não
  reproduz (opções TCP do nmap, payloads exatos do hping3) podem se comportar de outro
  jeito com tráfego real.
- A categoria é a heurística da IDS 6 (protocolo + porta), não o nome do ataque. Um alerta
  conta para a categoria do fluxo em que disparou.
- As regras de referência por categoria são uma seleção, não uma busca exaustiva no ET Open.
- O resultado vale para o ET Open 11345. Outra versão pode mudar a cobertura; o
  `execucao.json` registra qual foi usada.

## 6. Próximos passos sugeridos

- Decidir com o time qual perfil de rede usar como padrão (`padrao` x `laboratorio`) e,
  se possível, confirmar com o grupo parceiro o `HOME_NET` usado na criação do dataset.
- Avaliar habilitar, via `enable.conf` do `suricata-update`, as regras de varredura do nmap
  e de ping sweep, e medir o ganho com o mesmo PCAP.
- Repetir a análise com PCAP real do laboratório assim que existir.
- Preencher `extractor_version` e `ruleset_version` em
  `docs/contracts/features_contract_v0.yaml` (IDS 7) com os valores desta execução.

## 7. Como reproduzir

```bash
make suricata-demo
```

Ou, sem make, ver `services/suricata/README.md`.
