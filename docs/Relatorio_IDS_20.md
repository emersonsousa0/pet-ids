# IDS 20 — Relatório do serviço `alerts`

- **Task:** IDS 20 (SCRUM-33), épico E5 "Alertas e dashboard", Sprint 3.
- **História:** como analista de segurança, quero um serviço `alerts` que una regras e ML e aplique o limiar, para ver os alertas em um só lugar.
- **Responsável no Jira:** Júlio Leandro. **Tamanho:** G (5 pontos). **MoSCoW:** Must.
- **Data:** 2026-12-14. **Status deste trabalho:** implementado e testado localmente; contrato com as outras tasks ainda em rascunho.

## Atualização de 2026-12-16: contrato dos streams confirmado

O grupo confirmou os streams de captura e de regras (documento `redis_streams_v1.md` da IDS 16, que ainda não
está publicado no GitHub; o contrato da IDS 20 descreve os campos que o serviço consome): `ids:flows` (features) e `ids:suricata_alerts` (alertas do Suricata), ambos com campo `payload`
em JSON. O serviço foi adaptado:

- `RULE_STREAM` passou a `ids:suricata_alerts`, com o payload plano do contrato (`signature_id`, `category`,
  `severity` inteiro, `action` e outros). A severidade é gravada como texto; categoria vai para `description`.
- O `flow_id` do Suricata virou a chave do fluxo (`flows.external_flow_id`, único quando não nulo): regra,
  features e ML do mesmo `flow_id` compartilham uma linha. O índice de 5-tupla passou a ser parcial (só
  fluxos sem `flow_id`). A migração 002 foi ajustada e testada no caminho de atualização a partir da versão antiga.
- **Ainda não confirmado:** o stream e o payload das predições de ML (IDS 17). O nome `ids:predictions` é
  proposta minha, seguindo o prefixo `ids:`. A predição precisa repassar o `flow_id`.
- O `ids:flows` não é lido por este serviço (é a entrada da inferência). Quem grava essas features em
  `flows` ainda está em aberto (P3).
- Testes: **24 passam** (12 sem banco e 12 com PostgreSQL real), incluindo correlação por `flow_id`, fluxos
  diferentes com a mesma 5-tupla e payload exato do contrato. Execução ponta a ponta com Redis e PostgreSQL
  reais repetida com o novo formato.
- Os itens 1, 3 e 4 da seção 4 (nomes dos streams, quem cria o fluxo e a chave do fluxo) foram atualizados
  por esta decisão; a lista vigente de pendências está em `docs/contracts/alerts_contract_v0.yaml` (pendências abertas: P3, P7, P8, P9, P10, P12 e P13).
  O `capture_stream.py` publicado na branch da IDS 16 já segue a versão escolhida do `ids:flows` (campos
  soltos, sem `payload` e sem `flow_id`); por isso a pendência P12 (publicar o `flow_id`) continua aberta.

## Atualização 2 de 2026-12-16: texto da IDS 17 (predições de ML)

O Paulo enviou o formato final do stream de predições. O que mudou no serviço:

- Stream de ML: `ids:ml_predictions` (antes `ids:predictions`, que era palpite meu), campos **planos** dentro
  de `payload`: 5-tupla, `proto`, `prediction`, `score`, `model_name`, `model_version`. O `prediction` é
  guardado em `alerts.metadata`; não há rótulo nem horário na mensagem.
- O `flow_id` da predição vem **vazio**, e o `ids:flows` descrito nesse texto também não tem `flow_id`. A
  correlação por `flow_id` só funciona para alertas de regra; para o ML o serviço usa um contorno: liga pela
  5-tupla ao fluxo mais recente na janela `FLOW_MATCH_WINDOW_S` (padrão 600 s), nos dois sentidos de chegada.
  É uma heurística (P12): o correto é o capture publicar o `flow_id` e a inferência repassá-lo.
- O texto novo descreve `ids:flows` como campos soltos, sem `payload`, o que contradiz a descrição anterior
  (payload JSON com `flow_id`) e não cita `ids:suricata_alerts`. O contrato registra a decisão (P11 resolvida). O serviço `alerts` não lê `ids:flows`, então isso não o afeta diretamente.
- **Semântica do `score` (decidida):** é a probabilidade de ataque (0 a 1). A regra `score >= limiar` está
  correta; `score` fora de 0 a 1 é tratado como mensagem inválida (vai para `alerts.dead`).
- **`ids:flows` e `ids:suricata_alerts` (decididos):** vale a segunda versão do `ids:flows` (campos soltos, sem
  `flow_id`) e o `ids:suricata_alerts` é mantido como na primeira descrição, mesmo sem constar no texto da IDS 17.
- Testes: **30 passam** (13 sem banco e 17 com PostgreSQL real), incluindo o payload exato do Paulo, ML antes
  e depois do alerta de regra, 5-tupla diferente e fluxo fora da janela.

## 1. Objetivo e critério de aceitação

Critério de aceitação registrado na task:

> Dado resultados de regra e de ML, quando o score passa do limiar, então um alerta é gravado no banco com origem, fluxo e versão do modelo.

Objetivo da Sprint 3: o replay de PCAP termina em alertas de regra e de ML no banco (demonstração em 18/12). Esta task é a última etapa do pipeline: ela recebe o que o Suricata (IDS 18) e a inferência (IDS 17) produzem e grava tudo na tabela `alerts`.

## 2. Situação encontrada no repositório

- `services/alerts/` tinha só um README de uma linha.
- O banco (migração `001_initial_schema.sql`, IDS 19) tinha `alerts(flow_id, source, signature, description, severity, occurred_at, metadata)`, mas **sem campo para score nem para a versão do modelo**, que o critério de aceitação exige.
- Não havia, no repositório, nomes de Redis Streams nem formato de payload. As tasks que publicam (IDS 16, 17 e 18) estavam em andamento.
- O CI só rodava lint e `compileall` nos scripts.

## 3. O que foi feito

| Item | Arquivo |
|---|---|
| Migração do banco | `services/postgres/migrations/002_alerts_score_model_version.sql` |
| Serviço | `services/alerts/alerts_service/` (`config`, `models`, `decision`, `repository`, `consumer`, `main`) |
| Contêiner | `services/alerts/Dockerfile`, serviço `alerts` no `docker-compose.yml` (profile `alerts`) |
| Testes | `services/alerts/tests/` |
| CI | job `alerts` em `.github/workflows/ci.yml` (PostgreSQL 16 como serviço) |
| Contrato (rascunho) | `docs/contracts/alerts_contract_v0.yaml` |
| Documentação | `services/alerts/README.md`, `services/postgres/README.md`, este relatório |

### 3.1. Migração 002

Acrescenta a `alerts`: `score`, `model_version_id` (FK para `model_versions`) e `stream_message_id`. Cria:

- `alerts_ml_requires_model`: alerta com `source = 'ml'` exige modelo e score.
- `ux_alerts_source_stream_message`: índice único parcial que impede duplicar o alerta ao reprocessar uma mensagem.
- `ux_flows_tuple`: índice único em (`src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `started_at`) com `NULLS NOT DISTINCT`, para que regra e ML apontem para a mesma linha de `flows`.
- `idx_alerts_model_version_id`.

É idempotente (reaplicada sem erro) e registra `002_alerts_score_model_version` em `schema_migrations`. Requer PostgreSQL 15 ou superior; o compose usa a 16.

### 3.2. Regra de decisão

- **Alerta de regra (Suricata):** sempre gravado, com `source = 'suricata'`.
- **Alerta de ML:** gravado somente se `score >= ALERT_THRESHOLD` (padrão 0,5; faixa de 0 a 1, validada ao iniciar). Abaixo do limiar a mensagem é descartada e confirmada.
- Alerta de ML grava `score`, `model_version_id` (com *upsert* em `model_versions` por `model_name` + `version`) e `flow_id`.

### 3.3. Confiabilidade

- Uma transação por mensagem (fluxo, versão do modelo e alerta). O `XACK` ocorre só depois do commit.
- Reprocessar a mesma mensagem não duplica (índice único + `ON CONFLICT DO NOTHING`).
- Ao iniciar, o serviço assume as mensagens pendentes do grupo com `XAUTOCLAIM`, inclusive as de um consumidor que caiu com outro nome.
- Mensagem inválida (JSON quebrado, campo obrigatório ausente, porta fora de 0–65535) vai para o stream `alerts.dead` e é confirmada, para não travar a fila.
- Erro de banco deixa a mensagem pendente; o serviço reconecta e tenta de novo.

## 4. Decisões tomadas e suposições

Estas decisões **não foram confirmadas pelo grupo** e estão registradas como proposta no contrato:

1. Nomes dos streams: `suricata.alerts` e `flows.predictions`; mensagem com um campo `payload` em JSON.
2. O limiar vale só para ML, é único para todos os modelos e usa "maior ou igual".
3. O serviço `alerts` cria o fluxo (*upsert* pela 5-tupla e `started_at`) caso ele ainda não exista.
4. O `score` é uma probabilidade de 0 a 1.
5. `label` do ML é gravado em `signature`.

A lista completa de pendências, com a pessoa responsável por confirmar cada uma, está em `docs/contracts/alerts_contract_v0.yaml` (P1 a P9).

## 5. Verificação

Ambiente: PostgreSQL 16 e Redis instalados no ambiente de desenvolvimento (sem Docker), Python 3.12.

- **Testes:** 18 passaram na primeira versão (10 sem banco e 8 com PostgreSQL real); 24 após a atualização acima. Sem `TEST_DATABASE_URL`, os 8 com banco são pulados.
  - Limiar: abaixo (0,49), no limite (0,5) e acima; alerta de regra não passa por limiar; limiar fora de 0–1 é recusado.
  - Critério de aceitação: ML e regra gravados com origem, fluxo e versão do modelo; ambos compartilham uma única linha em `flows`.
  - Idempotência, mensagem inválida no dead-letter, erro de banco (mensagem fica pendente e é recuperada), pendente de outro consumidor, nova versão de modelo gera nova linha, banco recusa alerta de ML sem modelo.
  - Contrato: os exemplos do YAML são aceitos pelos modelos; nomes de streams, limiar padrão e campos obrigatórios do contrato batem com o código.
- **Ponta a ponta com Redis e PostgreSQL reais (limiar 0,7):** quatro mensagens publicadas.

| Mensagem | Resultado |
|---|---|
| ML, score 0,93, `random_forest` v3 | gravada: `source=ml`, `score=0.93`, modelo `random_forest v3` |
| ML, score 0,40 | descartada (abaixo do limiar) |
| Regra, `ET SCAN Nmap` | gravada: `source=suricata`, mesmo fluxo do alerta de ML |
| Payload que não é JSON | enviada a `alerts.dead` |

Resultado final: 2 alertas no banco apontando para o mesmo fluxo, 1 mensagem em `alerts.dead` e 0 pendentes nos streams.

- **Lint:** `ruff check .` sem erros; os arquivos novos estão formatados. O repositório já tinha 13 arquivos fora do padrão do `ruff format`, que não foram alterados.

### 5.1. Achado durante os testes

O `fakeredis` não devolve mensagens pendentes em `XREADGROUP` com id `0` e devolve um cursor diferente de `0-0` em `XAUTOCLAIM`. A recuperação de pendentes foi implementada relendo `XAUTOCLAIM` a partir de `0-0` até esvaziar (cada mensagem processada recebe `XACK` e sai da lista), o que não depende do cursor. Isso foi confirmado com Redis real no teste ponta a ponta.

## 6. O que não foi verificado

- Execução via `docker compose --profile alerts up` e a construção da imagem (o ambiente de desenvolvimento não tinha Docker).
- O job `alerts` do CI no GitHub Actions (só a sintaxe do YAML foi validada).
- Integração com os serviços reais de captura, inferência e Suricata, que ainda não publicam nos streams.
- Desempenho e volume: o serviço processa mensagem por mensagem; não houve teste de carga.

## 7. Como rodar

Ver `services/alerts/README.md` (subir serviços, aplicar migrações, enviar mensagens de teste e executar os testes). Os testes com banco **apagam o schema `public`** do banco informado: usar sempre um banco de teste.

## 8. Próximos passos

1. Confirmar P1 a P9 do contrato com IDS 16, 17, 18 e 19 e passar o status do contrato de `draft` para `confirmado`.
2. Alinhar com a IDS 19 se a migração 002 entra neste PR ou em PR separado.
3. Rodar o serviço no compose junto com captura, Suricata e inferência para a demonstração de 18/12.
4. Abrir o PR (`feature/ids-20-servico-alerts`) com a evidência deste relatório e pedir revisão de pelo menos um integrante, conforme o `CONTRIBUTING.md`.
