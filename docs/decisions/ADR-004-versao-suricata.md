# ADR-004: Versão de referência do Suricata na cadeia do projeto

- **Status:** Proposto (aguarda decisão do time)
- **Data:** 02/12/2026
- **Task:** IDS 14 (levantado na revisão do PR #29)
- **Relacionadas:** IDS 5, IDS 12, ADR-001
- **Evidências:** `docs/metrics/ids-14/paridade/`, `scripts/paridade_eve.py`

## Contexto

Hoje o repositório tem duas versões do Suricata:

| Onde | Versão | Origem da versão |
|---|---|---|
| `ids-sensor` (`Dockerfile` da raiz, IDS 4), usado na IDS 12 | 6.0.4 | padrão do `apt` do Ubuntu 22.04 (não foi escolha explícita) |
| `services/suricata` (IDS 14) | 8.0.3 | mesma versão da implementação complementar da IDS 5, fixada por digest |

A versão e a configuração podem mudar os eventos do `eve.json` e, por consequência, as
features extraídas pela IDS 12. O ADR-001 já pede o extrator "na mesma versão,
configuração e conjunto de regras do dataset".

### O que se sabe sobre a versão usada no dataset

- O artigo do grupo parceiro **não informa** a versão nem o `suricata.yaml`
  (`docs/Relatorio_Tecnico_IDS5-1.md`, seções 4 e 7).
- O artigo informa que o sensor era **Ubuntu 24.04.2 LTS**. O `apt` do Ubuntu 24.04
  instala o **Suricata 7.0.3** (`1:7.0.3-1build3`, conferido em 02/12/2026). Se o grupo
  instalou pelo `apt`, a versão original é a 7.0.3. Se usou o PPA da OISF ou compilou, a
  versão pode ser outra. **Isso é hipótese e precisa ser confirmado com o grupo.**
- Nenhuma das duas versões em uso no repositório (6.0.4 e 8.0.3) tem confirmação de que
  é a do dataset.

## Teste de paridade

O mesmo PCAP (`lab/gera_pcap_sintetico.py`, sha256 `48d3df68…`, 11.627 pacotes) foi
processado nas três versões candidatas, com o `suricata.yaml` padrão de cada uma, as
mesmas opções (`-k none --runmode single`) e sem regras. Depois os três `eve.json`
passaram pelo `build_row()` do conversor da IDS 12 (`scripts/transforma_eve.py`):

| Comparação | Linhas de fluxo | Casadas | Colunas do CSV divergentes |
|---|---:|---:|---:|
| 6.0.4 x 8.0.3 | 4.520 x 4.520 | 4.520 | 0 de 20 |
| 6.0.4 x 7.0.3 | 4.520 x 4.520 | 4.520 | 0 de 20 |
| 7.0.3 x 8.0.3 | 4.520 x 4.520 | 4.520 | 0 de 20 |

Diferenças só em campos que o conversor **não** usa: `tcp.ts_max_regions` e
`tcp.tc_max_regions` (a partir da 7.0) e `flow.tx_cnt` e `ip_v` (8.0). As contagens por
`event_type` também foram iguais.

**Conclusão do teste:** com este PCAP, a escolha entre 6.0.4, 7.0.3 e 8.0.3 não muda o
CSV da IDS 12. O teste não prova equivalência para qualquer tráfego. Pontos que podem
divergir e que o PCAP sintético não exercita:

- detecção de protocolo de aplicação (`app_proto`, coluna `service`), que evolui entre
  versões, inclusive o valor `failed`;
- timeouts e estados de fluxo em captura ao vivo (`flow.state`, `flow.reason`, fluxos
  encerrados por timeout x fim do PCAP);
- alertas: as regras ET Open são publicadas por versão do Suricata e o motor de detecção
  muda entre versões. Isso afeta a IDS 14, não o CSV da IDS 12.

## Decisão proposta

1. **Adotar o Suricata 8.0.3 (imagem de `services/suricata`) como referência da cadeia**
   (captura/extração da IDS 12, detecção da IDS 14 e o que vier depois), até o grupo
   parceiro informar a versão original. Motivos: é a versão já usada na IDS 5, está
   fixada por digest, tem suporte ativo (a série 6.0 já saiu de suporte) e a paridade
   mostrou que ela não muda o CSV da IDS 12.
2. **Não alterar o `ids-sensor` agora.** Quando o time aceitar este ADR, o `ids-sensor`
   passa a usar a mesma imagem (ou a IDS 12 passa a ler o `eve.json` gerado por
   `services/suricata`). Assim fica uma única versão no repositório.
3. **A compatibilidade com a transformação é garantida pelo teste de paridade.** Toda
   troca de versão ou de configuração do Suricata deve rodar `scripts/paridade_eve.py`
   com o mesmo PCAP nas duas versões e anexar o resultado ao PR. Divergência em qualquer
   coluna do CSV bloqueia a troca até ser explicada.
4. **Se o grupo confirmar outra versão (por exemplo, 7.0.3)**, troca-se a imagem em
   `services/suricata/Dockerfile` (`ARG SURICATA_IMAGEM`) e a URL do ET Open, e repete-se
   a paridade e a cobertura da IDS 14.
5. Registrar a versão escolhida em `extractor_version` no contrato de features (IDS 7).

## Alternativas consideradas

- **6.0.4 como referência:** já usada na IDS 12, mas veio por acaso do Ubuntu 22.04,
  não tem relação conhecida com o dataset e a série 6.0 está fora de suporte.
- **7.0.3 como referência:** é a mais provável para o dataset (Ubuntu 24.04), mas ainda
  sem confirmação. Fica como troca imediata se o grupo confirmar.
- **Manter duas versões:** é o estado atual. Mantém o risco de o modelo treinar com um
  extrator e rodar com outro sem ninguém perceber.

## Como repetir o teste de paridade

```bash
# eve.json de cada versão, com o mesmo PCAP e as mesmas opções (exemplo 6.0.4)
docker compose build ids-sensor
docker run --rm -v "$PWD/data:/d" --entrypoint suricata pet-ids-ids-sensor \
  -c /etc/suricata/suricata.yaml -r /d/pcap/sintetico_pareto.pcap \
  -l /d/paridade/v604 -k none --runmode single -S /dev/null

python scripts/paridade_eve.py \
  --a data/paridade/v604/eve.json --rotulo-a 6.0.4 \
  --b data/paridade/v803/eve.json --rotulo-b 8.0.3 \
  --saida data/paridade
```

## Pendências para aceitar

- Perguntar ao grupo parceiro a versão do Suricata e como foi instalada.
- Repetir a paridade com PCAP real do laboratório (IDS 26/31) quando existir.
- Aprovação do time; ao aceitar, trocar o status para **Aceito** e unificar o `ids-sensor`.
