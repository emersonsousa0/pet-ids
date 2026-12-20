# IDS 18: alertas do Suricata no Redis Streams (testes e validação)

**Objetivo:** publicar os alertas do `eve.json` do Suricata no stream `ids:suricata_alerts`,
no formato do contrato `docs/contracts/redis_streams_v1.md`, para o serviço `alerts`
(IDS 20) consumir.

**Divisão:** implementação do publicador (`services/suricata/publisher.py`, integração
no `ids-suricata`, `Dockerfile` e `docker-compose.yml`) com Erik; testes, validação e
documentação com Lucas.

Este relatório registra o que foi testado, como, e o que ficou em aberto. Os números são
da execução de 19/12/2026 sobre o commit `0d4fd61` do PR #38.

## 1. Ambiente

| Item | Valor |
|---|---|
| Suricata | 8.0.3 RELEASE, imagem `jasonish/suricata:8.0.3@sha256:3f7b2f06…95dca0` (Python 3.9) |
| Regras | ET Open 11345; `suricata.rules` sha256 `8b509a87…54cbc8`, 53.598 habilitadas |
| Perfil de rede | `laboratorio` (`EXTERNAL_NET=any`) |
| Redis | serviço `redis` do `docker-compose.yml` |
| Cliente Redis | `redis==5.2.1` na imagem do Suricata |
| Modelo da IDS 20 | `SuricataAlert` de `services/alerts/alerts_service/models.py` (PR #35), pydantic 2.10.4, Python 3.12 |

## 2. Dados de entrada

PCAP sintético `data/pcap/sintetico_pareto.pcap` (sha256 `48d3df68…5edd`, gerado por
`lab/gera_pcap_sintetico.py`, o mesmo da IDS 14). Eventos no `eve.json`:

| Tipo | Quantidade |
|---|---|
| `alert` | 1.517 |
| `flow` | 4.520 |
| `ftp` | 120 |
| `http` / `fileinfo` | 11 / 11 |
| `dns` / `snmp` / `stats` | 1 / 1 / 1 |

Os 1.517 alertas vêm de 11 assinaturas (1.502 `GPL …`, 15 `ET …`). Por protocolo: 1.500
ICMP, 15 TCP e 2 UDP. Só 17 alertas têm `app_proto` (`http` 9, `ftp` 6, `dns` 1, `snmp` 1).

## 3. Testes automatizados

32 testes em três arquivos em `services/suricata/` (execução: `make suricata-test`; ver
README do serviço).

| Arquivo | Testes | Resultado |
|---|---|---|
| `test_publisher.py` (Erik) | 6 | 6 ok |
| `test_publisher_bordas.py` | 19 | 19 ok |
| `test_integracao_redis.py` | 7 | 7 ok com Python 3.12 + IDS 20; na imagem do Suricata, 6 ok e 1 pulado |

O teste pulado na imagem do Suricata é a validação com o `SuricataAlert`: a IDS 20 usa
`datetime.UTC`, que só existe a partir do Python 3.11, e a imagem tem 3.9. Para rodá-lo, o
teste foi executado num contêiner `python:3.12-slim` na rede do compose com o código de
`services/alerts` do PR #35 montado.

O que os testes de borda conferem:

- payload com as mesmas 13 chaves, na mesma ordem do contrato, e tipo de cada campo;
- `flow_id` acima de 2^53 convertido em texto sem perder dígitos;
- alerta ICMP sem portas → `src_port` e `dst_port` = 0, `service` = `null`;
- evento `alert` sem campos opcionais (ou sem o objeto `alert`) → valores padrão;
- `dst_ip`/`dst_port` aceitos além de `dest_ip`/`dest_port`;
- linhas em branco não contam; linha cortada ou texto que não é JSON conta como `ignored`;
- assinatura com acento sai em UTF-8 no JSON (`ensure_ascii=False`);
- o mesmo alerta duas vezes no `eve.json`, ou o mesmo arquivo processado duas vezes,
  gera mensagens repetidas;
- `main()` com o `ping()` falhando levanta o erro antes de qualquer `XADD`.

## 4. Teste ponta a ponta

Comando: `REDE_PERFIL=laboratorio docker compose run --rm suricata pcap sintetico_pareto.pcap`.
Stream vazio antes do teste.

| Cenário | Como | Saída do publicador | `XLEN ids:suricata_alerts` | Código de saída |
|---|---|---|---|---|
| A. Redis disponível | padrão do compose | `{"alerts": 1517, "ignored": 4665}` | 1.517 (= alertas do `eve.json`) | 0 |
| B. Reprocessar o mesmo PCAP | repetir A | `{"alerts": 1517, "ignored": 4665}` | 3.034 | 0 |
| C. Sem `REDIS_URL` | `-e REDIS_URL=` | "REDIS_URL nao configurada; publicacao no Redis ignorada." | 3.034 (sem mudança) | 0 |
| D. Redis inacessível | `-e REDIS_URL=redis://127.0.0.1:1/0` | traceback (`ConnectionError`) + "Aviso: falha ao publicar no Redis; a saida local foi mantida." | 3.034 (sem mudança) | 0 |

Nos cenários C e D o `eve.json` e os demais arquivos foram gerados normalmente.

`ignored` = 4.665 é a soma dos eventos que não são `alert` (4.520 + 120 + 11 + 11 + 1 + 1 + 1).

## 5. Validação das mensagens no Redis

As 3.034 mensagens do stream depois dos cenários A e B foram lidas com `XRANGE` e
conferidas uma a uma:

| Verificação | Resultado |
|---|---|
| Campos da entrada do stream | só `payload` em 3.034 |
| Chaves e ordem do JSON iguais ao contrato | 3.034 (0 diferentes) |
| Aceitas por `SuricataAlert.model_validate` (IDS 20) | 3.034 (0 erros) |
| `service` | `null` 3.000; `http` 18; `ftp` 12; `dns` 2; `snmp` 2 |
| Tipos | portas, `signature_id` e `severity` int; demais campos string |

O `timestamp` sai no formato do Suricata (`2025-08-20T16:00:33.978244+0000`). Num teste
anterior com a primeira versão do publicador, o modelo da IDS 20 leu corretamente
`+0000`, `+00:00`, `-0300` e `Z`.

## 6. Pontos em aberto

1. **Duplicação ao reprocessar.** O publicador não guarda estado; processar o mesmo PCAP
   duas vezes publica os mesmos alertas duas vezes (cenário B). Na IDS 20, o índice único
   é `(source, stream_message_id)`, que muda a cada `XADD`, então a duplicata chega ao
   banco. Falta decidir com o responsável pela IDS 20 onde tratar: no publicador (marcar
   o que já foi publicado), no consumidor (chave natural como `flow_id` + `signature_id` +
   `timestamp`) ou nos dois. Para o pipeline ao vivo, em que cada `eve.json` é lido uma vez,
   isso não ocorre.
2. **Mensagem de erro com Redis fora.** O cenário D funciona (saída local mantida, código
   0), mas o traceback completo do Python aparece antes do aviso. Uma mensagem de uma
   linha seria mais clara. Não afeta o resultado.
3. **`service` quase sempre `null`.** É o comportamento do Suricata: o alerta só traz
   `app_proto` quando o protocolo de aplicação já foi identificado no fluxo. Para alertas
   ICMP (a maioria neste PCAP) não existe `app_proto`. O contrato foi atualizado para
   deixar claro que o campo aceita `null`.
4. **Contrato fora do `main`.** `docs/contracts/redis_streams_v1.md` estava só na branch
   `feat/ids-16-capture-service` (PR #36, fechado sem merge). Foi trazido para este PR com
   a tabela de campos de `ids:suricata_alerts` e a indicação de que o stream é publicado
   por `services/suricata` (IDS 18). A seção `ids:flows` não foi alterada.

## 7. Limitações

- O PCAP é sintético; a proporção de alertas ICMP (99%) não representa tráfego real do
  laboratório. O teste com PCAP do laboratório fica para quando ele existir (IDS 26/31).
- A validação com a IDS 20 usou o código do PR #35 como estava em 19/12/2026; se o
  modelo mudar antes do merge, o teste `test_mensagens_aceitas_pelo_servico_alerts` deve
  ser rodado de novo.
- O consumo pelo serviço `alerts` (XREADGROUP, gravação no banco) não foi testado aqui;
  foi validado só o formato que ele espera.

## 8. Como reproduzir

```bash
make suricata-regras        # ou ET_OPEN_URL=file:///saida/regras/emerging.rules-11345.tar.gz
make suricata-test          # 32 testes (1 pulado na imagem do Suricata)
REDE_PERFIL=laboratorio docker compose run --rm suricata pcap sintetico_pareto.pcap
docker compose exec redis redis-cli XLEN ids:suricata_alerts
```

Validação com o modelo da IDS 20 (Python 3.12, código do PR #35 em `services/alerts`):

```bash
docker run --rm --network pet-ids_default -v "$PWD:/repo:ro" -w /repo \
    -e REDIS_URL=redis://redis:6379/0 python:3.12-slim sh -c \
    "pip install -q redis==5.2.1 pydantic==2.10.4 && \
     python -m unittest -v services.suricata.test_integracao_redis"
```
