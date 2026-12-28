# IDS 23 — Relatório do dashboard no Grafana

- **Task:** IDS 23 (SCRUM-36), épico E5 "Alertas e dashboard", Sprint 4.
- **História:** como analista de segurança, quero um dashboard no Grafana, para acompanhar alertas e comparar regras e ML.
- **Responsável no Jira:** Júlio Leandro. **Tamanho:** G (5 pontos). **MoSCoW:** Must.
- **Data:** 2026-12-28. **Status deste trabalho:** implementado e testado localmente com mensagens sintéticas; falta validar com o modelo real.

## 1. Objetivo e critério de aceitação

Critério de aceitação registrado na task:

> Dado alertas no banco, quando abro o Grafana, então vejo alertas por hora, principais origens, proporção normal e anômalo, últimos alertas e painel de concordância regras × ML.

A task também cita o Plano de Trabalho, que pede um dashboard em tempo real.

## 2. Situação encontrada no repositório

- `services/grafana/` tinha só um README, e não havia Grafana no `docker-compose.yml`.
- O banco já guardava os alertas de regra e de ML, com score, fluxo e versão do modelo (IDS 19 e IDS 20).
- **As predições abaixo do limiar eram descartadas pelo serviço `alerts`.** O banco só conhecia os fluxos anômalos. A proporção daria sempre 100% anômalo, e a concordância não distinguiria "o ML considerou normal" de "o ML não avaliou".

## 3. O que foi feito

| Item | Arquivo |
|---|---|
| Dashboard | `services/grafana/dashboards/ids-alertas.json` |
| Provisionamento (fonte de dados e dashboard) | `services/grafana/provisioning/` |
| Contêiner | serviço `grafana` (12.4.18) no `docker-compose.yml`; variáveis `GRAFANA_*` no `.env.example` |
| Migração do banco | `services/postgres/migrations/003_ml_predictions.sql` |
| Gravação das predições | `services/alerts/alerts_service/` (`consumer`, `repository`) |
| Testes | `services/alerts/tests/test_dashboard.py` (novo) e `test_pipeline.py` |
| Script de teste manual | `testar_alerts.sh` (passa a aplicar a migração 003) |
| Documentação | READMEs de `grafana`, `alerts` e `postgres`, contrato do `alerts` e este relatório |

### 3.1. Painéis

| Critério | Painel | Conteúdo |
|---|---|---|
| Alertas por hora | Alertas por hora | barras por hora, separadas em regras e ML |
| Principais origens | Principais origens | 10 IPs de origem com mais alertas, por detector |
| Proporção normal e anômalo | Proporção normal × anômalo | predições abaixo do limiar × no limiar ou acima |
| Últimos alertas | Últimos alertas | 50 alertas mais recentes, com origem, destino, severidade, score e modelo |
| Concordância regras × ML | Concordância regras × ML (taxa e contagem por fluxo) | ver 3.3 |

Há ainda três totais no topo: alertas de regra, alertas de ML e predições de ML. O dashboard é a página inicial do Grafana, mostra as últimas 24 horas e se atualiza a cada 10 segundos.

![Dashboard com dados sintéticos](img/ids-23-dashboard.png)

*Imagem gerada com dados sintéticos; os números não medem o desempenho do modelo.*

### 3.2. Migração 003

Cria `ml_predictions`, com todas as predições válidas: fluxo, versão do modelo, score, limiar vigente e horário. A coluna `is_anomaly` é calculada pelo banco com a mesma regra do alerta (`score >= limiar`).

- A predição e o alerta, quando existe, são gravados na mesma transação.
- `stream_message_id` é único: reprocessar a mensagem não duplica a predição.
- A regra que decide o que vira alerta não mudou.
- A migração pode ser reaplicada sem erro e deve ser aplicada **antes** de atualizar o serviço `alerts`.

### 3.3. Cálculo da concordância

A unidade é o fluxo. Cada fluxo avaliado pelo ML cai em um de quatro casos: ambos alertam, nenhum alerta, só a regra alerta ou só o ML alerta.

> taxa = (ambos alertam + nenhum alerta) ÷ fluxos avaliados pelo ML

Fluxos com alerta de regra e sem predição aparecem à parte e não entram na taxa. Como a maior parte do tráfego costuma ser normal, "nenhum alerta" puxa a taxa para cima; por isso o painel mostra também as contagens.

## 4. Decisões tomadas e suposições

Estas decisões **ainda não foram confirmadas pelo grupo**:

1. Guardar todas as predições em uma tabela nova, em vez de gravar as normais em `alerts`.
2. "Principais origens" foi interpretado como IPs de origem. A divisão por detector (`source`) aparece nas cores dos painéis.
3. Um fluxo com várias predições no período conta como anômalo se ao menos uma delas for anômala.
4. O dashboard só é alterado pelo arquivo JSON versionado; edições na tela não são salvas.
5. O Grafana usa o mesmo usuário do PostgreSQL que os serviços, com permissão de escrita. É aceitável no ambiente local (porta só em `127.0.0.1`); antes de expor, é preciso criar um usuário de leitura.

## 5. Verificação

Ambiente: Docker Desktop no Windows 11, PostgreSQL 16, Redis 7, Grafana 12.4.18. Os testes automáticos rodaram com Python 3.13; o contêiner do `alerts` usa Python 3.12.

- **Testes:** os 40 testes do serviço `alerts` passaram com PostgreSQL real, 7 deles novos.
  - Predição abaixo do limiar não gera alerta, mas é guardada; no limite, gera alerta e predição anômala no mesmo fluxo; reprocessar não duplica.
  - As consultas SQL são lidas do próprio JSON do dashboard e executadas no banco, com as macros do Grafana trocadas por SQL equivalente. Os cinco painéis do critério têm o resultado conferido, e todas as consultas rodam também com o banco vazio.
- **Ponta a ponta (Redis → `alerts` → PostgreSQL → Grafana):** em contêineres, com mensagens sintéticas e limiar 0,5. As consultas dos 9 painéis responderam sem erro pela API do Grafana.

| Medida | Resultado |
|---|---:|
| Predições gravadas | 378 |
| Predições normais | 269 (71%) |
| Predições anômalas (alertas de ML) | 109 (29%) |
| Alertas de regra | 89 |
| Mensagens em `alerts.dead` | 0 |

| Veredito por fluxo | Fluxos |
|---|---:|
| Concordam: ambos alertam | 63 |
| Concordam: nenhum alerta | 249 |
| Discordam: só a regra alerta | 20 |
| Discordam: só o ML alerta | 46 |
| Regra sem avaliação do ML (fora da taxa) | 6 |

A taxa é (63 + 249) ÷ 378 = 82,5%. Os totais conferem: 63 + 46 = 109 alertas de ML e 63 + 20 + 6 = 89 alertas de regra.

- **Lint:** `ruff check .` sem erros no repositório inteiro, após corrigir um erro anterior a este trabalho (E402 em `services/capture/test_capture_stream.py`). Os arquivos Python alterados em `services/alerts` estão formatados; outros 18 arquivos do repositório já estavam fora do padrão do `ruff format` e não foram alterados.

## 6. O que não foi verificado

- Predições do modelo real: o `docker-compose.yml` não tem o serviço do MLflow, de onde a inferência carrega o modelo.
- Integração com captura e Suricata em execução; as mensagens foram publicadas diretamente nos streams.
- O CI no GitHub Actions com estas alterações.
- `testar_alerts.sh` após a alteração (só a sintaxe foi validada).
- Desempenho e volume: `ml_predictions` cresce uma linha por predição e não há política de retenção.

### 6.1. Limitações conhecidas

- **Horário:** o alerta de regra usa o horário do pacote; o de ML, o da gravação (P13 do contrato). Ao reproduzir um PCAP antigo, é preciso ajustar o período no Grafana.
- **Ligação entre regra e ML:** a predição chega sem `flow_id`, e os fluxos são ligados pela 5-tupla em uma janela de 10 minutos (P12). Ligações erradas afetam a concordância.
- **Histórico:** predições anteriores à migração 003 não foram guardadas e não entram na proporção nem na concordância.

## 7. Como rodar

Ver `services/grafana/README.md` (subir serviços, aplicar migrações e abrir o dashboard em `http://localhost:3000`). Os testes com banco **apagam o schema `public`** do banco informado: usar sempre um banco de teste.

## 8. Próximos passos

1. Alinhar a migração 003 com a IDS 19.
2. Validar o dashboard com captura, Suricata e o modelo real em execução.
3. Publicar o `flow_id` na captura e repassá-lo na inferência (P12, IDS 16 e IDS 17), para uma concordância mais precisa.
4. Formatar os 18 arquivos antigos fora do padrão do `ruff format`, que fazem o hook de pre-commit falhar.
5. Abrir o PR (`feature/ids-23-dashboard-grafana`) com a evidência deste relatório e pedir revisão de pelo menos um integrante, conforme o `CONTRIBUTING.md`.
