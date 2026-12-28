# services/grafana/

Dashboard de alertas do IDS, comparando regras (Suricata) e ML. A fonte de dados e o dashboard são
provisionados por arquivo: não há nada a configurar na tela.

Tasks relacionadas: IDS 23, 29, 37.

![Dashboard com dados sintéticos](../../docs/img/ids-23-dashboard.png)

*Imagem gerada com dados sintéticos; os números não medem o desempenho do modelo.*

## Rodar

```bash
docker compose up -d --wait postgres redis grafana
for f in services/postgres/migrations/*.sql; do
  docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U ids -d ids < "$f"
done
docker compose --profile alerts up -d --build alerts
```

Abra <http://localhost:3000> (usuário `admin`, senha `ids_dev`). O dashboard é a página inicial e se
atualiza a cada 10 s. Para gerar alguns alertas de teste, use `./testar_alerts.sh`; o alerta de regra
desse script tem data fixa (14/12/2026), então ajuste o período para vê-lo.

Variáveis opcionais no `.env`: `GRAFANA_PORT`, `GRAFANA_USER`, `GRAFANA_PASSWORD`. Usuário e senha só
valem na primeira subida; depois ficam gravados no volume `grafanadata`.

## Painéis

| Painel | O que mostra | Tabela |
|---|---|---|
| Alertas por hora | Alertas por hora, por detector | `alerts` |
| Principais origens | 10 IPs de origem com mais alertas | `alerts`, `flows` |
| Proporção normal × anômalo | Predições abaixo do limiar × no limiar ou acima | `ml_predictions` |
| Concordância regras × ML | Taxa e contagem de fluxos por veredito | `ml_predictions`, `alerts` |
| Últimos alertas | 50 alertas mais recentes | `alerts`, `flows`, `model_versions` |

### Como ler a concordância

A unidade é o fluxo. A taxa é (ambos alertam + nenhum alerta) ÷ fluxos avaliados pelo ML. Como a maior
parte do tráfego costuma ser normal, "nenhum alerta" puxa a taxa para cima: olhe também as contagens.
Fluxos com alerta de regra e sem predição aparecem à parte e não entram na taxa.

## Limitações

- **Horário:** o alerta de regra usa o horário do pacote e o de ML, o da gravação (P13 no contrato do
  `alerts`). Ao reproduzir um PCAP antigo, ajuste o período para incluir a data da captura.
- **Ligação entre regra e ML:** sem `flow_id` na predição, os fluxos são ligados pela 5-tupla numa janela
  de 10 min (P12). Ligações erradas afetam a concordância.
- **Histórico:** predições anteriores à migração 003 não foram guardadas e não entram na proporção nem na
  concordância.
- **Acesso ao banco:** o Grafana usa o mesmo usuário do PostgreSQL que os serviços, com permissão de
  escrita. É aceitável no ambiente local (porta só em `127.0.0.1`); antes de expor, crie um usuário de leitura.

## Alterar o dashboard

A fonte da verdade é `dashboards/ids-alertas.json`; edições na tela não são salvas. Edite o arquivo e o
Grafana o recarrega sozinho. As consultas são testadas no CI por `services/alerts/tests/test_dashboard.py`.
